package machoent

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"encoding/xml"
	"io"
	"os"
	"os/exec"
	"strings"
)

const (
	lcCodeSignature       = 0x1d
	csMagicEmbeddedSuper  = 0xfade0cc0
	csMagicEntitlements   = 0xfade7171
	csMagicDEREntitlement = 0xfade7172
)

// ExtractEntitlements extracts macOS code-signing entitlements from a Mach-O binary
// (including universal/fat binaries) using pure Go LC_CODE_SIGNATURE parsing,
// with a fallback to `codesign` when running on macOS.
func ExtractEntitlements(targetPath string) (map[string]string, error) {
	if ent, err := extractPureGo(targetPath); err == nil && len(ent) > 0 {
		return ent, nil
	}
	return extractViaCodesign(targetPath)
}

func extractPureGo(binPath string) (map[string]string, error) {
	f, err := os.Open(binPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Try fat binary first
	if fat, err := macho.NewFatFile(f); err == nil {
		defer fat.Close()
		for _, arch := range fat.Arches {
			if xmlBytes, ok := readEntitlementsXML(arch.File, f, int64(arch.Offset)); ok {
				return parsePlistDict(xmlBytes)
			}
		}
		return nil, nil
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	mf, err := macho.NewFile(f)
	if err != nil {
		return nil, err
	}
	defer mf.Close()

	if xmlBytes, ok := readEntitlementsXML(mf, f, 0); ok {
		return parsePlistDict(xmlBytes)
	}
	return nil, nil
}

func readEntitlementsXML(mf *macho.File, ra io.ReaderAt, archOffset int64) ([]byte, bool) {
	for _, load := range mf.Loads {
		raw := load.Raw()
		if len(raw) < 16 {
			continue
		}
		cmd := mf.ByteOrder.Uint32(raw[0:4])
		if cmd != lcCodeSignature {
			continue
		}
		dataOff := int64(mf.ByteOrder.Uint32(raw[8:12]))
		dataSize := int64(mf.ByteOrder.Uint32(raw[12:16]))
		if dataSize <= 12 || dataSize > 32*1024*1024 {
			continue
		}
		blob := make([]byte, dataSize)
		if _, err := ra.ReadAt(blob, archOffset+dataOff); err != nil {
			continue
		}
		if xmlBytes, ok := parseSuperBlobForEntitlements(blob); ok {
			return xmlBytes, true
		}
	}
	return nil, false
}

func parseSuperBlobForEntitlements(blob []byte) ([]byte, bool) {
	if len(blob) < 12 {
		return nil, false
	}
	magic := binary.BigEndian.Uint32(blob[0:4])
	if magic != csMagicEmbeddedSuper {
		return nil, false
	}
	count := binary.BigEndian.Uint32(blob[8:12])
	for i := uint32(0); i < count; i++ {
		idxOff := 12 + int(i)*8
		if idxOff+8 > len(blob) {
			break
		}
		off := int(binary.BigEndian.Uint32(blob[idxOff+4 : idxOff+8]))
		if off < 0 || off+8 > len(blob) {
			continue
		}
		subMagic := binary.BigEndian.Uint32(blob[off : off+4])
		subLen := int(binary.BigEndian.Uint32(blob[off+4 : off+8]))
		if subMagic == csMagicEntitlements && subLen > 8 && off+subLen <= len(blob) {
			return blob[off+8 : off+subLen], true
		}
	}
	return nil, false
}

func extractViaCodesign(targetPath string) (map[string]string, error) {
	cmd := exec.Command("codesign", "-d", "--entitlements", "-", "--xml", targetPath)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return nil, err
	}
	if idx := bytes.Index(out, []byte("<?xml")); idx >= 0 {
		out = out[idx:]
	}
	return parsePlistDict(out)
}

// parsePlistDict parses a standard Apple XML plist <dict> into flat key -> string values.
func parsePlistDict(data []byte) (map[string]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	result := make(map[string]string)

	inTopDict := false
	depth := 0
	var currentKey string

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return result, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				depth++
				if depth == 1 {
					inTopDict = true
				}
			case "key":
				if inTopDict && depth == 1 {
					var k string
					if err := dec.DecodeElement(&k, &t); err == nil {
						currentKey = strings.TrimSpace(k)
					}
				}
			case "true":
				if inTopDict && depth == 1 && currentKey != "" {
					result[currentKey] = "true"
					currentKey = ""
				}
			case "false":
				if inTopDict && depth == 1 && currentKey != "" {
					result[currentKey] = "false"
					currentKey = ""
				}
			case "string", "integer", "real":
				if inTopDict && depth == 1 && currentKey != "" {
					var v string
					if err := dec.DecodeElement(&v, &t); err == nil {
						result[currentKey] = strings.TrimSpace(v)
					}
					currentKey = ""
				}
			case "array":
				if inTopDict && depth == 1 && currentKey != "" {
					var vals []string
					for {
						sub, serr := dec.Token()
						if serr != nil {
							break
						}
						if se, ok := sub.(xml.StartElement); ok && se.Name.Local == "string" {
							var sv string
							if err := dec.DecodeElement(&sv, &se); err == nil {
								vals = append(vals, strings.TrimSpace(sv))
							}
						} else if ee, ok := sub.(xml.EndElement); ok && ee.Name.Local == "array" {
							break
						}
					}
					result[currentKey] = "[" + strings.Join(vals, ", ") + "]"
					currentKey = ""
				}
			}
		case xml.EndElement:
			if t.Name.Local == "dict" {
				depth--
				if depth == 0 {
					inTopDict = false
				}
			}
		}
	}
	return result, nil
}
