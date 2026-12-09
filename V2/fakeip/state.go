package fakeip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
	"os"
)

// The state file (version 1):
//
//	header  "AFIP" | u16 version | u8 prefix bits | u32 base address | u32 crc of the 11 bytes before
//	records kind u8 | payload | u32 crc of kind and payload
//	  recAssign  u32 address | u16 length | host     the address now stands for host, and the cursor is there
//	  recWrap    (no payload)                          the cursor has wrapped at least once
//	  recCursor  u32 address                           the cursor is there
//
// Replaying the records in order gives the pool; a record that is cut short or fails its crc ends the replay and is
// removed. Records are only ever appended; a rewrite (compaction, Flush) writes a new file and renames it over the old.
const (
	fileMagic   = "AFIP"
	fileVersion = 1
	headerLen   = 15

	recAssign byte = 1
	recWrap   byte = 2
	recCursor byte = 3
)

type fileState struct {
	prefix    netip.Prefix
	entries   []Entry
	cursor    uint32
	cursorSet bool
	cycle     bool
	records   int
	file      *stateFile
}

type stateFile struct {
	f    *os.File
	path string
	// broken: an append failed, so the file may end in a torn record that would hide every later one at replay. The owner
	// rewrites the whole state before the next append.
	broken bool
	// inject, when set, replaces the write of an append (tests).
	inject func(b []byte) (int, error)
}

func headerBytes(prefix netip.Prefix) []byte {
	b := make([]byte, 0, headerLen)
	b = append(b, fileMagic...)
	b = binary.BigEndian.AppendUint16(b, fileVersion)
	b = append(b, byte(prefix.Bits()))
	b = binary.BigEndian.AppendUint32(b, addrToU32(prefix.Masked().Addr()))
	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
}

func recordBytes(kind byte, v uint32, host string) []byte {
	b := []byte{kind}
	switch kind {
	case recAssign:
		b = binary.BigEndian.AppendUint32(b, v)
		b = binary.BigEndian.AppendUint16(b, uint16(len(host)))
		b = append(b, host...)
	case recCursor:
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
}

// openStateFile reads the file at path (creating it when it is missing or unusable, the unusable one moves to path.bad)
// and leaves it open for appending.
func openStateFile(path string, prefix netip.Prefix) (fileState, Info, error) {
	var info Info
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fileState{}, info, err
	}
	st := fileState{prefix: prefix}
	good := 0
	if err == nil {
		reason := ""
		switch {
		case len(data) < headerLen || string(data[:4]) != fileMagic || crc32.ChecksumIEEE(data[:headerLen-4]) != binary.BigEndian.Uint32(data[headerLen-4:headerLen]):
			reason = "header"
		case binary.BigEndian.Uint16(data[4:6]) != fileVersion:
			reason = "version"
		case int(data[6]) != prefix.Bits() || binary.BigEndian.Uint32(data[7:11]) != addrToU32(prefix.Masked().Addr()):
			reason = "prefix"
		}
		if reason != "" {
			// A state this code cannot use must never keep the pool (and with it every start) from opening: keep the
			// file as path.bad for inspection, replacing an older one, and start empty. The cache is only an
			// optimisation. When even the rename fails, the fresh file written below replaces it.
			_ = os.Remove(path + ".bad")
			_ = os.Rename(path, path+".bad")
			info.Reset = reason
			data = nil
		} else {
			good, info.Truncated = replay(&st, data)
		}
	}
	if data == nil {
		// A fresh file, written whole and renamed in so a crash never leaves half a header.
		sf := &stateFile{path: path}
		if err := sf.rewrite(fileState{prefix: prefix}); err != nil {
			return fileState{}, info, err
		}
		st.file = sf
		return st, info, nil
	}
	if good < len(data) {
		if err := os.Truncate(path, int64(good)); err != nil {
			return fileState{}, info, err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fileState{}, info, err
	}
	st.file = &stateFile{f: f, path: path}
	info.Loaded = len(st.entries)
	return st, info, nil
}

// replay applies the records after the header; it returns how many bytes were good and whether any were dropped.
func replay(st *fileState, data []byte) (good int, truncated bool) {
	pos := headerLen
	good = pos
	byAddr := map[uint32]string{}
	byHost := map[string]uint32{}
	for pos < len(data) {
		rest := data[pos:]
		n := recordLen(rest)
		if n <= 0 || n > len(rest) || crc32.ChecksumIEEE(rest[:n-4]) != binary.BigEndian.Uint32(rest[n-4:n]) {
			truncated = true
			break
		}
		switch rest[0] {
		case recAssign:
			v := binary.BigEndian.Uint32(rest[1:5])
			host := string(rest[7 : n-4])
			if old, ok := byAddr[v]; ok {
				delete(byHost, old)
			}
			if prev, ok := byHost[host]; ok {
				delete(byAddr, prev)
			}
			byAddr[v], byHost[host] = host, v
			st.cursor, st.cursorSet = v, true
			st.records++
		case recWrap:
			st.cycle = true
		case recCursor:
			st.cursor, st.cursorSet = binary.BigEndian.Uint32(rest[1:5]), true
		}
		pos += n
		good = pos
	}
	for v, h := range byAddr {
		st.entries = append(st.entries, Entry{u32ToAddr(v), h})
	}
	return good, truncated
}

// recordLen is the length of the record at the start of b (crc included), or 0 when it cannot be one.
func recordLen(b []byte) int {
	switch b[0] {
	case recAssign:
		if len(b) < 7 {
			return 0
		}
		return 7 + int(binary.BigEndian.Uint16(b[5:7])) + 4
	case recWrap:
		return 1 + 4
	case recCursor:
		return 1 + 4 + 4
	}
	return 0
}

func (s *stateFile) append(kind byte, v uint32, host string) error {
	b := recordBytes(kind, v, host)
	var err error
	if s.inject != nil {
		_, err = s.inject(b)
	} else {
		_, err = s.f.Write(b)
	}
	if err != nil {
		s.broken = true
	}
	return err
}

// rewrite replaces the file with st, durably, and continues appending to the new one.
func (s *stateFile) rewrite(st fileState) error {
	var buf bytes.Buffer
	buf.Write(headerBytes(st.prefix))
	for _, e := range st.entries {
		buf.Write(recordBytes(recAssign, addrToU32(e.Addr), e.Host))
	}
	if st.cycle {
		buf.Write(recordBytes(recWrap, 0, ""))
	}
	if st.cursorSet {
		buf.Write(recordBytes(recCursor, st.cursor, ""))
	}
	tmp := s.path + ".tmp"
	if err := writeFileSync(tmp, buf.Bytes()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if s.f != nil {
		_ = s.f.Close()
	}
	s.f, s.broken = f, false
	return nil
}

func writeFileSync(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
