package fakeip

import (
	"bufio"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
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
	prefix      netip.Prefix
	assignments map[string]uint32
	pending     *string // replacement at cursor when repairing a broken append
	cursor      uint32
	cursorSet   bool
	cycle       bool
	records     int
	file        *stateFile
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
	return encodeRecord(make([]byte, 0, 11+len(host)), kind, v, host)
}

func encodeRecord(buf []byte, kind byte, v uint32, host string) []byte {
	b := append(buf[:0], kind)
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
func (p *Pool) openStateFile(path string) (fileState, Info, error) {
	prefix := p.prefix
	var info Info
	st := fileState{prefix: prefix}
	input, err := os.Open(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fileState{}, info, err
	}
	var good int64
	if err == nil {
		// One full record including the longest possible uint16-sized name.
		r := bufio.NewReaderSize(input, 65535+11)
		data, err := r.Peek(headerLen)
		if err != nil && !errors.Is(err, io.EOF) {
			input.Close()
			return fileState{}, info, err
		}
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
			input.Close()
			_ = os.Remove(path + ".bad")
			_ = os.Rename(path, path+".bad")
			info.Reset = reason
		} else {
			_, _ = r.Discard(headerLen)
			good, info.Truncated, err = p.replay(&st, r)
			input.Close()
			if err != nil {
				return fileState{}, info, err
			}
		}
	}
	if good == 0 {
		// A fresh file, written whole and renamed in so a crash never leaves half a header.
		sf := &stateFile{path: path}
		if err := sf.rewrite(fileState{prefix: prefix}); err != nil {
			return fileState{}, info, err
		}
		st.file = sf
		return st, info, nil
	}
	if info.Truncated {
		if err := os.Truncate(path, good); err != nil {
			return fileState{}, info, err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fileState{}, info, err
	}
	st.file = &stateFile{f: f, path: path}
	info.Loaded = len(p.byHost)
	return st, info, nil
}

// Replay directly into the unpublished pool. Keep the last valid offset
// for torn tails. A disk read failure must never truncate the file.
func (p *Pool) replay(st *fileState, r *bufio.Reader) (int64, bool, error) {
	good := int64(headerLen)
	for {
		head, err := r.Peek(1)
		if err == io.EOF {
			return good, false, nil
		}
		if err == nil && head[0] == recAssign {
			head, err = r.Peek(7)
		}
		if err != nil {
			if err == io.EOF {
				return good, true, nil
			}
			return good, false, err
		}
		n := recordLen(head)
		if n <= 0 {
			return good, true, nil
		}
		rest, err := r.Peek(n)
		if err != nil && err != io.EOF {
			return good, false, err
		}
		if len(rest) < n || crc32.ChecksumIEEE(rest[:n-4]) != binary.BigEndian.Uint32(rest[n-4:]) {
			return good, true, nil
		}
		switch rest[0] {
		case recAssign:
			v := binary.BigEndian.Uint32(rest[1:5])
			if v >= p.first && v < p.last {
				p.set(v, string(rest[7:n-4]))
			}
			st.cursor, st.cursorSet = v, true
			st.records++
		case recWrap:
			st.cycle = true
		case recCursor:
			st.cursor, st.cursorSet = binary.BigEndian.Uint32(rest[1:5]), true
		}
		_, _ = r.Discard(n)
		good += int64(n)
	}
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
	tmp := s.path + ".tmp"
	if err := writeStateSync(tmp, st); err != nil {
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

// Stream compaction through a fixed buffer. The caller renames the file
// only after all records, the explicit cursor and the final sync succeeded.
func writeStateSync(path string, st fileState) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
	}()
	w := bufio.NewWriter(f)
	if _, err := w.Write(headerBytes(st.prefix)); err != nil {
		return err
	}
	var scratch []byte
	write := func(kind byte, v uint32, host string) error {
		scratch = encodeRecord(scratch, kind, v, host)
		_, err := w.Write(scratch)
		return err
	}
	for h, v := range st.assignments {
		if st.pending != nil && (v == st.cursor || h == *st.pending) {
			continue
		}
		if err := write(recAssign, v, h); err != nil {
			return err
		}
	}
	if st.pending != nil {
		if err := write(recAssign, st.cursor, *st.pending); err != nil {
			return err
		}
	}
	if st.cycle {
		if err := write(recWrap, 0, ""); err != nil {
			return err
		}
	}
	if st.cursorSet {
		if err := write(recCursor, st.cursor, ""); err != nil {
			return err
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Sync()
}
