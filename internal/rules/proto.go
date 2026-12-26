package rules

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

type GeoIPList struct{ Entries []GeoIP }

type GeoIP struct {
	CountryCode  string
	CIDRs        []CIDR
	ReverseMatch bool
}

type CIDR struct {
	IP     []byte
	Prefix uint32
}

type GeoSiteList struct{ Entries []GeoSite }

type GeoSite struct {
	CountryCode string
	Domains     []Domain
}

type DomainType uint32

const (
	Plain DomainType = iota
	Regex
	RootDomain
	Full
)

type Domain struct {
	Type       DomainType
	Value      string
	Attributes []DomainAttribute
}

type DomainAttribute struct {
	Key  string
	Bool *bool
	Int  *int64
}

type field struct {
	number uint64
	wire   uint64
	value  uint64
	data   []byte
}

func fields(data []byte, visit func(field) error) error {
	for len(data) > 0 {
		key, n := binary.Uvarint(data)
		if n <= 0 || key>>3 == 0 || key>>3 > (1<<29)-1 {
			return errors.New("invalid protobuf field key")
		}
		data = data[n:]
		f := field{number: key >> 3, wire: key & 7}
		switch f.wire {
		case 0:
			f.value, n = binary.Uvarint(data)
			if n <= 0 {
				return errors.New("invalid protobuf varint")
			}
		case 1:
			n = 8
		case 2:
			length, size := binary.Uvarint(data)
			if size <= 0 || length > uint64(len(data)-size) {
				return errors.New("invalid protobuf length-delimited field")
			}
			n = size + int(length)
			f.data = data[size:n]
		case 5:
			n = 4
		default:
			return fmt.Errorf("unsupported protobuf wire type %d", f.wire)
		}
		if n > len(data) {
			return errors.New("truncated protobuf field")
		}
		if err := visit(f); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func (f field) expect(wire uint64) error {
	if f.wire != wire {
		return fmt.Errorf("protobuf field %d has wire type %d, expected %d", f.number, f.wire, wire)
	}
	return nil
}

func appendBytes(dst []byte, number uint64, value []byte) []byte {
	dst = binary.AppendUvarint(dst, number<<3|2)
	dst = binary.AppendUvarint(dst, uint64(len(value)))
	return append(dst, value...)
}

func appendVarint(dst []byte, number, value uint64) []byte {
	dst = binary.AppendUvarint(dst, number<<3)
	return binary.AppendUvarint(dst, value)
}

func listEntries(data []byte, visit func([]byte) error) error {
	return fields(data, func(f field) error {
		if f.number != 1 {
			return nil
		}
		if err := f.expect(2); err != nil {
			return err
		}
		return visit(f.data)
	})
}

func DecodeGeoIPList(data []byte) (GeoIPList, error) {
	var list GeoIPList
	err := listEntries(data, func(raw []byte) error {
		entry, err := decodeGeoIP(raw)
		if err == nil {
			list.Entries = append(list.Entries, entry)
		}
		return err
	})
	return list, err
}

func decodeGeoIP(data []byte) (GeoIP, error) {
	var entry GeoIP
	err := fields(data, func(f field) error {
		switch f.number {
		case 1:
			entry.CountryCode = string(f.data)
			return f.expect(2)
		case 2:
			if err := f.expect(2); err != nil {
				return err
			}
			cidr, err := decodeCIDR(f.data)
			if err != nil {
				return err
			}
			entry.CIDRs = append(entry.CIDRs, cidr)
		case 3:
			entry.ReverseMatch = f.value != 0
			return f.expect(0)
		}
		return nil
	})
	return entry, err
}

func decodeCIDR(data []byte) (CIDR, error) {
	var cidr CIDR
	err := fields(data, func(f field) error {
		switch f.number {
		case 1:
			cidr.IP = append([]byte(nil), f.data...)
			return f.expect(2)
		case 2:
			if f.value > math.MaxUint32 {
				return errors.New("protobuf CIDR prefix overflows uint32")
			}
			cidr.Prefix = uint32(f.value)
			return f.expect(0)
		}
		return nil
	})
	return cidr, err
}

func EncodeGeoIPList(list GeoIPList) []byte {
	var data []byte
	for _, entry := range list.Entries {
		raw := appendBytes(nil, 1, []byte(entry.CountryCode))
		for _, cidr := range entry.CIDRs {
			encoded := appendBytes(nil, 1, cidr.IP)
			if cidr.Prefix != 0 {
				encoded = appendVarint(encoded, 2, uint64(cidr.Prefix))
			}
			raw = appendBytes(raw, 2, encoded)
		}
		if entry.ReverseMatch {
			raw = appendVarint(raw, 3, 1)
		}
		data = appendBytes(data, 1, raw)
	}
	return data
}

func DecodeGeoSiteList(data []byte) (GeoSiteList, error) {
	var list GeoSiteList
	err := listEntries(data, func(raw []byte) error {
		var entry GeoSite
		err := fields(raw, func(f field) error {
			switch f.number {
			case 1:
				entry.CountryCode = string(f.data)
				return f.expect(2)
			case 2:
				if err := f.expect(2); err != nil {
					return err
				}
				domain, err := decodeDomain(f.data)
				if err != nil {
					return err
				}
				entry.Domains = append(entry.Domains, domain)
			}
			return nil
		})
		if err == nil {
			list.Entries = append(list.Entries, entry)
		}
		return err
	})
	return list, err
}

func decodeDomain(data []byte) (Domain, error) {
	var domain Domain
	err := fields(data, func(f field) error {
		switch f.number {
		case 1:
			if f.value > math.MaxUint32 {
				return errors.New("protobuf domain type overflows uint32")
			}
			domain.Type = DomainType(f.value)
			return f.expect(0)
		case 2:
			domain.Value = string(f.data)
			return f.expect(2)
		case 3:
			if err := f.expect(2); err != nil {
				return err
			}
			attr, err := decodeAttribute(f.data)
			if err != nil {
				return err
			}
			domain.Attributes = append(domain.Attributes, attr)
		}
		return nil
	})
	return domain, err
}

func decodeAttribute(data []byte) (DomainAttribute, error) {
	var attr DomainAttribute
	err := fields(data, func(f field) error {
		switch f.number {
		case 1:
			attr.Key = string(f.data)
			return f.expect(2)
		case 2:
			value := f.value != 0
			attr.Bool, attr.Int = &value, nil
			return f.expect(0)
		case 3:
			value := int64(f.value)
			attr.Int, attr.Bool = &value, nil
			return f.expect(0)
		}
		return nil
	})
	return attr, err
}

func EncodeGeoSiteList(list GeoSiteList) []byte {
	var data []byte
	for _, entry := range list.Entries {
		raw := appendBytes(nil, 1, []byte(entry.CountryCode))
		for _, domain := range entry.Domains {
			var encoded []byte
			if domain.Type != Plain {
				encoded = appendVarint(encoded, 1, uint64(domain.Type))
			}
			encoded = appendBytes(encoded, 2, []byte(domain.Value))
			for _, attr := range domain.Attributes {
				value := appendBytes(nil, 1, []byte(attr.Key))
				if attr.Int != nil {
					value = appendVarint(value, 3, uint64(*attr.Int))
				} else if attr.Bool != nil {
					var boolean uint64
					if *attr.Bool {
						boolean = 1
					}
					value = appendVarint(value, 2, boolean)
				}
				encoded = appendBytes(encoded, 3, value)
			}
			raw = appendBytes(raw, 2, encoded)
		}
		data = appendBytes(data, 1, raw)
	}
	return data
}

func entryTag(raw []byte) (string, error) {
	var tag string
	err := fields(raw, func(f field) error {
		if f.number == 1 {
			tag = string(f.data)
			return f.expect(2)
		}
		return nil
	})
	return tag, err
}
