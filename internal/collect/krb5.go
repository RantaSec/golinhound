package collect

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

const (
	// MaxKeytabSize caps Kerberos keytab file reads.
	MaxKeytabSize = 32 << 20 // 32 MiB
	// MaxCCacheSize caps Kerberos credential cache file reads.
	MaxCCacheSize = 32 << 20 // 32 MiB
)

// keytabEntry holds the principal and realm parsed from one keytab record.
type keytabEntry struct {
	Principal string
	Realm     string
}

// ccacheCredential holds the principal, lifetime metadata, and KDC-compatible
// TicketHash parsed from one Kerberos credential cache entry.
type ccacheCredential struct {
	ClientPrincipal string
	ClientRealm     string
	ServerPrincipal string
	StartTime       time.Time
	EndTime         time.Time
	RenewTill       time.Time
	TicketHash      string
}

// loadKeytab reads and parses filePath within the timeout/cancellation boundary of ctx.
func loadKeytab(ctx context.Context, filePath string) ([]keytabEntry, error) {
	data, err := readFileWithCtx(ctx, filePath, MaxKeytabSize)
	if err != nil {
		return nil, err
	}
	return parseKeytab(data)
}

// loadCCache reads and parses filePath within the timeout/cancellation boundary of ctx.
func loadCCache(ctx context.Context, filePath string) ([]ccacheCredential, error) {
	data, err := readFileWithCtx(ctx, filePath, MaxCCacheSize)
	if err != nil || len(data) == 0 {
		return nil, err
	}
	return parseCCache(data)
}

// parseKeytab decodes an MIT Kerberos v2 keytab (0x0502) and returns the
// principal and realm of each entry. Legacy v1 (0x0501) keytabs from early
// 1990s Kerberos used host-native byte order and have been superseded by
// big-endian v2 across MIT Kerberos, Heimdal, SSSD, and Samba/AD; supporting
// only v2 allows parsing directly with cryptobyte's big-endian primitives.
func parseKeytab(b []byte) ([]keytabEntry, error) {
	s := cryptobyte.String(b)
	var version uint16
	if !s.ReadUint16(&version) || version != 0x0502 {
		return nil, errors.New("invalid keytab header")
	}

	var entries []keytabEntry
	for !s.Empty() {
		var rawSize uint32
		if !s.ReadUint32(&rawSize) {
			return entries, errors.New("truncated keytab entry size")
		}
		size := int32(rawSize)
		if size == 0 {
			break
		}
		if size < 0 {
			if !s.Skip(int(-int64(size))) {
				return entries, errors.New("truncated keytab entry")
			}
			continue
		}
		var er, realm, comp, key cryptobyte.String
		var rawComp uint16
		if !s.ReadBytes((*[]byte)(&er), int(size)) || !er.ReadUint16(&rawComp) {
			return entries, errors.New("truncated keytab entry")
		}
		numComponents := int(int16(rawComp))
		if numComponents < 1 || numComponents > len(er)/2 || !er.ReadUint16LengthPrefixed(&realm) || realm.Empty() {
			return entries, errors.New("invalid keytab principal")
		}
		components := make([]string, numComponents)
		for i := range components {
			if !er.ReadUint16LengthPrefixed(&comp) || comp.Empty() {
				return entries, errors.New("truncated keytab component")
			}
			components[i] = string(comp)
		}
		// Skip name_type (4) + timestamp (4) + vno8 (1) + keytype (2) = 11 bytes, then validate uint16-prefixed key.
		if !er.Skip(11) || !er.ReadUint16LengthPrefixed(&key) || key.Empty() {
			return entries, errors.New("truncated keytab entry")
		}
		entries = append(entries, keytabEntry{
			Principal: strings.Join(components, "/") + "@" + string(realm),
			Realm:     string(realm),
		})
	}
	return entries, nil
}

// parseCCache decodes an MIT Kerberos v3 or v4 credential cache (0x0503 or
// 0x0504). Legacy v1/v2 (0x0501/0x0502) caches used host-native byte order
// and have been obsolete since Kerberos 5 (1999); supporting only big-endian
// v3/v4 allows parsing directly with cryptobyte's big-endian primitives.
func parseCCache(b []byte) ([]ccacheCredential, error) {
	s := cryptobyte.String(b)
	var version uint16
	if !s.ReadUint16(&version) || (version != 0x0503 && version != 0x0504) {
		return nil, errors.New("invalid ccache header")
	}

	if version == 0x0504 {
		var hdr, val cryptobyte.String
		var tag uint16
		if !s.ReadUint16LengthPrefixed(&hdr) {
			return nil, errors.New("truncated ccache header")
		}
		for !hdr.Empty() {
			if !hdr.ReadUint16(&tag) || !hdr.ReadUint16LengthPrefixed(&val) {
				return nil, errors.New("invalid ccache header tag")
			}
		}
	}

	if _, _, ok := readCCachePrincipal(&s); !ok {
		return nil, errors.New("invalid ccache default principal")
	}

	var creds []ccacheCredential
	for !s.Empty() {
		cred, err := parseCCacheCred(&s, version)
		if err != nil {
			return creds, err
		}
		creds = append(creds, cred)
	}
	return creds, nil
}

// parseCCacheCred decodes a single MIT Kerberos v3 (0x0503) or v4 (0x0504)
// marshaled credential from s. Used for both FILE credential caches and SSSD
// KCM cred_blobs (which store MIT v4 marshaled credentials verbatim).
func parseCCacheCred(s *cryptobyte.String, version uint16) (ccacheCredential, error) {
	clientPrincipal, clientRealm, ok := readCCachePrincipal(s)
	if !ok {
		return ccacheCredential{}, errors.New("invalid ccache client principal")
	}
	serverPrincipal, _, ok := readCCachePrincipal(s)
	if !ok {
		return ccacheCredential{}, errors.New("invalid ccache server principal")
	}
	keyHdr := 2
	if version == 0x0503 {
		keyHdr = 4
	}
	var authTime, startTime, endTime, renewTill, numAddrs, numAuthData uint32
	if !s.Skip(keyHdr) || !skipUint32Prefixed(s) ||
		!s.ReadUint32(&authTime) || !s.ReadUint32(&startTime) ||
		!s.ReadUint32(&endTime) || !s.ReadUint32(&renewTill) ||
		!s.Skip(5) || !s.ReadUint32(&numAddrs) {
		return ccacheCredential{}, errors.New("truncated ccache credential")
	}
	for range numAddrs {
		if !s.Skip(2) || !skipUint32Prefixed(s) {
			return ccacheCredential{}, errors.New("truncated ccache address")
		}
	}
	if !s.ReadUint32(&numAuthData) {
		return ccacheCredential{}, errors.New("truncated ccache authdata count")
	}
	for range numAuthData {
		if !s.Skip(2) || !skipUint32Prefixed(s) {
			return ccacheCredential{}, errors.New("truncated ccache authdata")
		}
	}
	var ticket []byte
	if !readUint32Bytes(s, &ticket) || !skipUint32Prefixed(s) {
		return ccacheCredential{}, errors.New("truncated ccache ticket")
	}
	return ccacheCredential{
		ClientPrincipal: clientPrincipal,
		ClientRealm:     clientRealm,
		ServerPrincipal: serverPrincipal,
		StartTime:       time.Unix(int64(startTime), 0),
		EndTime:         time.Unix(int64(endTime), 0),
		RenewTill:       time.Unix(int64(renewTill), 0),
		TicketHash:      computeTicketHash(ticket),
	}, nil
}

// computeTicketHash returns the Windows KDC Event 4768/4769 TicketHash
// (standard Base64 with padding, no CRLF, of SHA-256 over the raw
// Ticket.enc-part.cipher bytes) matching kdcsvc.dll!KdcHashTicketEncryptedPart.
//
// On older/unpatched Windows DCs where WIL feature
// Feature_Servicing_ExtendedAuditingForKerberos is disabled,
// kdcsvc.dll!KdcEncryptTicketEncryptedPart_Old calls CryptBinaryToStringW with
// CRYPT_STRING_BASE64 (0x1) without CRYPT_STRING_NOCRLF (0x40000000), which
// appends a trailing "\r\n" (46 chars instead of 44). golinhound intentionally
// emits only the clean 44-char modern form; SIEM queries against unpatched DCs
// should trim trailing whitespace.
//
// Returns "" if ticketDER is not a valid RFC 4120 DER-encoded Ticket.
func computeTicketHash(ticketDER []byte) string {
	cipher, ok := extractTicketCipher(ticketDER)
	if !ok {
		return ""
	}
	sum := sha256.Sum256(cipher)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// extractTicketCipher parses an RFC 4120 §5.3 DER-encoded Ticket:
//
//	Ticket ::= [APPLICATION 1] SEQUENCE {
//	    tkt-vno  [0] INTEGER (5),
//	    realm    [1] Realm,
//	    sname    [2] PrincipalName,
//	    enc-part [3] EncryptedData
//	}
//	EncryptedData ::= SEQUENCE {
//	    etype  [0] Int32,
//	    kvno   [1] UInt32 OPTIONAL,
//	    cipher [2] OCTET STRING
//	}
//
// and returns the raw value bytes inside enc-part.cipher (excluding ASN.1 tag
// and length), which is the buffer passed to KdcHashTicketEncryptedPart.
func extractTicketCipher(ticketDER []byte) ([]byte, bool) {
	s := cryptobyte.String(ticketDER)
	var appBody, tktSeq, encPartCtx, encDataSeq, cipherCtx, cipherOctets cryptobyte.String
	var discarded cryptobyte.String

	// [APPLICATION 1] constructed (class=0x40, constructed=0x20, number=1).
	if !s.ReadASN1(&appBody, asn1.Tag(0x61)) || !s.Empty() {
		return nil, false
	}
	if !appBody.ReadASN1(&tktSeq, asn1.SEQUENCE) || !appBody.Empty() {
		return nil, false
	}
	// Skip tkt-vno [0], realm [1], sname [2].
	if !tktSeq.ReadASN1(&discarded, asn1.Tag(0).Constructed().ContextSpecific()) ||
		!tktSeq.ReadASN1(&discarded, asn1.Tag(1).Constructed().ContextSpecific()) ||
		!tktSeq.ReadASN1(&discarded, asn1.Tag(2).Constructed().ContextSpecific()) ||
		!tktSeq.ReadASN1(&encPartCtx, asn1.Tag(3).Constructed().ContextSpecific()) ||
		!tktSeq.Empty() {
		return nil, false
	}
	if !encPartCtx.ReadASN1(&encDataSeq, asn1.SEQUENCE) || !encPartCtx.Empty() {
		return nil, false
	}
	// etype [0] (required), kvno [1] (OPTIONAL), cipher [2] (required).
	if !encDataSeq.ReadASN1(&discarded, asn1.Tag(0).Constructed().ContextSpecific()) {
		return nil, false
	}
	var hasKVNO bool
	if !encDataSeq.ReadOptionalASN1(&discarded, &hasKVNO, asn1.Tag(1).Constructed().ContextSpecific()) {
		return nil, false
	}
	if !encDataSeq.ReadASN1(&cipherCtx, asn1.Tag(2).Constructed().ContextSpecific()) || !encDataSeq.Empty() {
		return nil, false
	}
	if !cipherCtx.ReadASN1(&cipherOctets, asn1.OCTET_STRING) || !cipherCtx.Empty() || cipherOctets.Empty() {
		return nil, false
	}
	return cipherOctets, true
}

func readCCachePrincipal(s *cryptobyte.String) (string, string, bool) {
	var rawComp uint32
	var realm string
	if !s.Skip(4) || !s.ReadUint32(&rawComp) || !readUint32String(s, &realm) {
		return "", "", false
	}
	numComponents := int(int32(rawComp))
	if numComponents < 0 || numComponents > len(*s)/4 {
		return "", "", false
	}
	components := make([]string, numComponents)
	for i := range components {
		if !readUint32String(s, &components[i]) {
			return "", "", false
		}
	}
	return strings.Join(components, "/"), realm, true
}

func readUint32Bytes(s *cryptobyte.String, out *[]byte) bool {
	var n uint32
	var b []byte
	if !s.ReadUint32(&n) || !s.ReadBytes(&b, int(n)) {
		return false
	}
	*out = b
	return true
}

func readUint32String(s *cryptobyte.String, out *string) bool {
	var b []byte
	if !readUint32Bytes(s, &b) {
		return false
	}
	*out = string(b)
	return true
}

func skipUint32Prefixed(s *cryptobyte.String) bool {
	var n uint32
	return s.ReadUint32(&n) && s.Skip(int(n))
}
