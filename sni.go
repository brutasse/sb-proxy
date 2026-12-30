package proxy

import "strings"

// sniFromClientHello extracts the SNI from a ClientHello record, or "" when
// the record is truncated, carries no server_name extension, or is not a
// ClientHello at all. Offsets follow RFC 8446 §4.1.2: the handshake type is
// 1, the record length is 2 bytes, so every field after the record header
// starts at offset 5.
func sniFromClientHello(b []byte) string {
	if len(b) < 5 || b[0] != 0x16 {
		return ""
	}
	off := 5
	if off+4 > len(b) || b[off] != 0x01 { // handshake: type ClientHello
		return ""
	}
	off += 4 // handshake type + 3-byte length
	if off+2 > len(b) {
		return ""
	}
	off += 2 // legacy_version
	if off+32 > len(b) {
		return ""
	}
	off += 32 // random
	if off >= len(b) {
		return ""
	}
	sid := int(b[off])
	off++
	if off+sid > len(b) {
		return ""
	}
	off += sid // legacy_session_id
	if off+2 > len(b) {
		return ""
	}
	cl := int(b[off])<<8 | int(b[off+1])
	off += 2
	if off+cl > len(b) {
		return ""
	}
	off += cl // cipher_suites
	if off >= len(b) {
		return ""
	}
	cml := int(b[off])
	off++
	if off+cml > len(b) {
		return ""
	}
	off += cml // compression_methods
	if off+2 > len(b) {
		return ""
	}
	el := int(b[off])<<8 | int(b[off+1])
	off += 2
	extEnd := off + el
	if extEnd > len(b) {
		extEnd = len(b)
	}
	for off+4 <= extEnd {
		t := int(b[off])<<8 | int(b[off+1])
		l := int(b[off+2])<<8 | int(b[off+3])
		off += 4
		if off+l > extEnd {
			break
		}
		if t == 0x0000 && l >= 5 { // extension_type_server_name
			return serverName(b[off : off+l])
		}
		off += l
	}
	return ""
}

// serverName parses the server_name extension body: list length, then the
// first host_name entry.
func serverName(body []byte) string {
	if len(body) < 2 {
		return ""
	}
	listLen := int(body[0])<<8 | int(body[1])
	off := 2
	if off+listLen > len(body) {
		off = len(body)
	}
	for off+3 <= off+listLen && off+3 <= len(body) {
		if body[off] != 0x00 { // name_type_host_name
			off++
			continue
		}
		nl := int(body[off+1])<<8 | int(body[off+2])
		off += 3
		if off+nl > len(body) {
			return ""
		}
		return strings.ToLower(string(body[off : off+nl]))
	}
	return ""
}
