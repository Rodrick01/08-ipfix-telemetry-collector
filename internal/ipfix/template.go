package ipfix

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	// variableLength is the field length that marks a variable-length element.
	variableLength = 0xFFFF

	// enterpriseBit marks an element that belongs to a private enterprise number.
	enterpriseBit = 0x8000

	// minTemplateID is the lowest ID a template may have; lower values are set IDs.
	minTemplateID = 256
)

// Field is one field specifier of a template.
type Field struct {
	ID         uint16 // information element ID, without the enterprise bit
	Length     uint16 // variableLength for a variable-length element
	Enterprise uint32 // 0 for an IANA element
}

// Template describes the layout of the data records that refer to it.
type Template struct {
	ID     uint16
	Fields []Field

	// ScopeCount is the number of scope fields. It is zero for a data template and at
	// least one for an options template.
	ScopeCount int

	// minLength is the shortest record the template can describe. What is left of a data
	// set below this length is padding.
	minLength int

	// seen is when the template last arrived. Over UDP a template that is not refreshed
	// expires.
	seen time.Time
}

// IsOptions reports whether the template describes options records.
func (t *Template) IsOptions() bool { return t.ScopeCount > 0 }

// parseTemplateRecord reads one template record from the start of b. It returns the
// template and the number of bytes it took. A template with no fields is a withdrawal:
// it is returned with an empty field list.
func parseTemplateRecord(b []byte, options bool) (*Template, int, error) {
	if len(b) < 4 {
		return nil, 0, errors.New("template record cut short")
	}

	t := &Template{ID: binary.BigEndian.Uint16(b[0:2])}
	fieldCount := int(binary.BigEndian.Uint16(b[2:4]))

	// A withdrawal has no scope count, even in an options template set.
	if fieldCount == 0 {
		return t, 4, nil
	}
	if t.ID < minTemplateID {
		return nil, 0, fmt.Errorf("invalid template ID %d", t.ID)
	}

	offset := 4
	if options {
		if len(b) < 6 {
			return nil, 0, fmt.Errorf("options template %d cut short", t.ID)
		}
		t.ScopeCount = int(binary.BigEndian.Uint16(b[4:6]))
		if t.ScopeCount == 0 || t.ScopeCount > fieldCount {
			return nil, 0, fmt.Errorf("options template %d has %d scope fields out of %d", t.ID, t.ScopeCount, fieldCount)
		}
		offset = 6
	}

	t.Fields = make([]Field, 0, fieldCount)
	for i := 0; i < fieldCount; i++ {
		if len(b) < offset+4 {
			return nil, 0, fmt.Errorf("template %d cut short at field %d", t.ID, i)
		}
		field := Field{
			ID:     binary.BigEndian.Uint16(b[offset : offset+2]),
			Length: binary.BigEndian.Uint16(b[offset+2 : offset+4]),
		}
		offset += 4

		if field.ID&enterpriseBit != 0 {
			if len(b) < offset+4 {
				return nil, 0, fmt.Errorf("template %d cut short at field %d", t.ID, i)
			}
			field.ID &^= enterpriseBit
			field.Enterprise = binary.BigEndian.Uint32(b[offset : offset+4])
			offset += 4
		}

		if field.Length == variableLength {
			t.minLength++ // the length prefix
		} else {
			t.minLength += int(field.Length)
		}
		t.Fields = append(t.Fields, field)
	}

	if t.minLength == 0 {
		return nil, 0, fmt.Errorf("template %d describes records with no length", t.ID)
	}
	return t, offset, nil
}
