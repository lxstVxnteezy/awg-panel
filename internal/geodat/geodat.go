// Package geodat reads the v2ray/Xray rule files geosite.dat and
// geoip.dat (protobuf) as a stream, keeping only the categories asked for,
// so a 90 MB geosite.dat never has to fit in memory.
//
//	GeoSiteList { repeated GeoSite entry = 1 }
//	GeoSite     { string country_code = 1; repeated Domain domain = 2 }
//	Domain      { Type type = 1; string value = 2; repeated Attribute attribute = 3 }
//	            Type: Plain (keyword) = 0, Regex = 1, Domain = 2, Full = 3
//	GeoIPList   { repeated GeoIP entry = 1 }
//	GeoIP       { string country_code = 1; repeated CIDR cidr = 2; bool reverse_match = 3 }
//	CIDR        { bytes ip = 1; uint32 prefix = 2 }
package geodat

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// Domain rule types of geosite.
const (
	Keyword = 0 // Plain: the name contains the value
	Regex   = 1
	Root    = 2 // the domain and its subdomains
	Full    = 3 // exactly this name
)

// Rule is one geosite domain rule.
type Rule struct {
	Type  int
	Value string
}

// String is the rule in the text form of v2ray domain lists ("domain:",
// "full:", "keyword:", "regexp:").
func (r Rule) String() string {
	switch r.Type {
	case Keyword:
		return "keyword:" + r.Value
	case Regex:
		return "regexp:" + r.Value
	case Full:
		return "full:" + r.Value
	default:
		return r.Value
	}
}

// maxMessage bounds one category; a corrupt length must not allocate
// gigabytes.
const maxMessage = 64 << 20

var errCorrupt = errors.New("geodat: corrupt file")

func readVarint(r *bufio.Reader) (uint64, error) {
	var v uint64
	for shift := uint(0); shift < 64; shift += 7 {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v |= uint64(b&0x7f) << shift
		if b < 0x80 {
			return v, nil
		}
	}
	return 0, errCorrupt
}

// field is one protobuf field of a message held in memory.
type field struct {
	num  int
	wire int
	v    uint64 // varint
	b    []byte // length-delimited
}

func fields(b []byte) ([]field, error) {
	var out []field
	for len(b) > 0 {
		key, n := uvarint(b)
		if n <= 0 {
			return nil, errCorrupt
		}
		b = b[n:]
		f := field{num: int(key >> 3), wire: int(key & 7)}
		switch f.wire {
		case 0:
			v, n := uvarint(b)
			if n <= 0 {
				return nil, errCorrupt
			}
			f.v, b = v, b[n:]
		case 2:
			l, n := uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return nil, errCorrupt
			}
			f.b, b = b[n:n+int(l)], b[n+int(l):]
		case 1:
			if len(b) < 8 {
				return nil, errCorrupt
			}
			b = b[8:]
		case 5:
			if len(b) < 4 {
				return nil, errCorrupt
			}
			b = b[4:]
		default:
			return nil, errCorrupt
		}
		out = append(out, f)
	}
	return out, nil
}

func uvarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * uint(i))
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

// entries calls fn with the code and raw bytes of each top-level entry
// (field 1 of the list) whose code is wanted; the others are skipped
// unread.
func entries(r io.Reader, want map[string]bool, fn func(code string, msg []byte) error) error {
	br := bufio.NewReaderSize(r, 1<<16)
	for {
		key, err := readVarint(br)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if key != 1<<3|2 { // field 1, length-delimited
			return errCorrupt
		}
		l, err := readVarint(br)
		if err != nil {
			return err
		}
		if l > maxMessage {
			return fmt.Errorf("geodat: entry of %d bytes", l)
		}
		// the code is the entry's first field: peek at it before reading
		// the whole entry
		head, _ := br.Peek(min(int(l), 2+64))
		code := ""
		if len(head) > 2 && head[0] == 1<<3|2 && int(head[1]) <= len(head)-2 {
			code = strings.ToLower(string(head[2 : 2+int(head[1])]))
		}
		if !want[code] {
			if _, err := br.Discard(int(l)); err != nil {
				return err
			}
			continue
		}
		msg := make([]byte, l)
		if _, err := io.ReadFull(br, msg); err != nil {
			return err
		}
		if err := fn(code, msg); err != nil {
			return err
		}
	}
}

func wanted(codes []string) map[string]bool {
	m := map[string]bool{}
	for _, c := range codes {
		m[strings.ToLower(strings.TrimSpace(c))] = true
	}
	return m
}

// Sites reads the domain rules of the given geosite categories (case
// does not matter). Categories missing from the file are reported.
func Sites(r io.Reader, codes []string) (map[string][]Rule, error) {
	out := map[string][]Rule{}
	err := entries(r, wanted(codes), func(code string, msg []byte) error {
		fs, err := fields(msg)
		if err != nil {
			return err
		}
		for _, f := range fs {
			if f.num != 2 || f.wire != 2 {
				continue
			}
			df, err := fields(f.b)
			if err != nil {
				return err
			}
			var rule Rule
			for _, d := range df {
				switch {
				case d.num == 1 && d.wire == 0:
					rule.Type = int(d.v)
				case d.num == 2 && d.wire == 2:
					rule.Value = string(d.b)
				}
			}
			if rule.Value != "" {
				out[code] = append(out[code], rule)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, missing(codes, len(out), func(c string) bool { _, ok := out[c]; return ok })
}

// IPs reads the networks of the given geoip categories.
func IPs(r io.Reader, codes []string) (map[string][]netip.Prefix, error) {
	out := map[string][]netip.Prefix{}
	err := entries(r, wanted(codes), func(code string, msg []byte) error {
		fs, err := fields(msg)
		if err != nil {
			return err
		}
		for _, f := range fs {
			if f.num != 2 || f.wire != 2 {
				continue
			}
			cf, err := fields(f.b)
			if err != nil {
				return err
			}
			var ip []byte
			var bits uint64
			for _, c := range cf {
				switch {
				case c.num == 1 && c.wire == 2:
					ip = c.b
				case c.num == 2 && c.wire == 0:
					bits = c.v
				}
			}
			a, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			if p, err := a.Unmap().Prefix(int(bits)); err == nil {
				out[code] = append(out[code], p)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, missing(codes, len(out), func(c string) bool { _, ok := out[c]; return ok })
}

func missing(codes []string, found int, has func(string) bool) error {
	var miss []string
	for _, c := range codes {
		c = strings.ToLower(strings.TrimSpace(c))
		if c != "" && !has(c) {
			miss = append(miss, c)
		}
	}
	if len(miss) > 0 {
		return &MissingError{Codes: miss}
	}
	return nil
}

// MissingError names categories the file does not have; what was found
// is still returned.
type MissingError struct{ Codes []string }

func (e *MissingError) Error() string {
	return "в файле нет категорий: " + strings.Join(e.Codes, ", ")
}
