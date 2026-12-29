package asar

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
)

// Entry represents a single file inside an Electron ASAR archive.
type Entry struct {
	Path     string
	Size     int64
	Offset   int64 // absolute byte offset in the .asar file (when Unpacked == false)
	Unpacked bool
}

// Archive provides streaming read access to files stored in an Electron .asar archive
// without extracting the archive to disk.
type Archive struct {
	f          *os.File
	baseOffset int64
	Entries    []Entry
}

type headerNode struct {
	Files    map[string]headerNode `json:"files"`
	Size     int64                 `json:"size"`
	Offset   string                `json:"offset"`
	Unpacked bool                  `json:"unpacked"`
}

// Open parses an ASAR archive header using the Chromium Pickle layout:
//   [0:4]   uint32 pickle1 payload size (typically 4)
//   [4:8]   uint32 header pickle total size
//   [8:12]  uint32 header pickle payload size
//   [12:16] uint32 header JSON string byte length
//   [16..]  UTF-8 JSON header, followed by concatenated file data at offset (8 + headerPickleSize)
func Open(filePath string) (*Archive, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}

	var pre [16]byte
	if _, err := io.ReadFull(f, pre[:]); err != nil {
		f.Close()
		return nil, fmt.Errorf("read asar preamble: %w", err)
	}

	sizeField := binary.LittleEndian.Uint32(pre[0:4])
	headerPickleSize := binary.LittleEndian.Uint32(pre[4:8])
	jsonLen := binary.LittleEndian.Uint32(pre[12:16])

	if sizeField != 4 || jsonLen == 0 || jsonLen > 64*1024*1024 || headerPickleSize < jsonLen {
		f.Close()
		return nil, fmt.Errorf("invalid asar header (sizeField=%d headerSize=%d jsonLen=%d)", sizeField, headerPickleSize, jsonLen)
	}

	headerBytes := make([]byte, jsonLen)
	if _, err := io.ReadFull(f, headerBytes); err != nil {
		f.Close()
		return nil, fmt.Errorf("read asar header json: %w", err)
	}

	var root headerNode
	if err := json.Unmarshal(headerBytes, &root); err != nil {
		f.Close()
		return nil, fmt.Errorf("parse asar header json: %w", err)
	}

	baseOffset := int64(8) + int64(headerPickleSize)
	var entries []Entry
	flatten("", root, baseOffset, &entries)

	return &Archive{
		f:          f,
		baseOffset: baseOffset,
		Entries:    entries,
	}, nil
}

func flatten(prefix string, node headerNode, baseOffset int64, out *[]Entry) {
	if node.Files != nil {
		for name, child := range node.Files {
			childPath := name
			if prefix != "" {
				childPath = path.Join(prefix, name)
			}
			flatten(childPath, child, baseOffset, out)
		}
		return
	}
	if prefix == "" {
		return
	}
	var off int64
	if !node.Unpacked && node.Offset != "" {
		if parsed, err := strconv.ParseInt(node.Offset, 10, 64); err == nil {
			off = baseOffset + parsed
		}
	}
	*out = append(*out, Entry{
		Path:     prefix,
		Size:     node.Size,
		Offset:   off,
		Unpacked: node.Unpacked,
	})
}

// Reader returns a bounded io.Reader for a packed entry inside the archive.
func (a *Archive) Reader(e Entry) io.Reader {
	if e.Unpacked || e.Size <= 0 {
		return io.LimitReader(a.f, 0)
	}
	return io.NewSectionReader(a.f, e.Offset, e.Size)
}

func (a *Archive) Close() error {
	if a.f != nil {
		return a.f.Close()
	}
	return nil
}
