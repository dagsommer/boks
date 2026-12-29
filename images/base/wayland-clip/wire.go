package main

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"syscall"
)

// A Wayland message is a header of the object id and (size<<16 | opcode), then arguments in
// 32-bit words. File descriptors do not travel in the stream but as SCM_RIGHTS beside it.

type message struct {
	obj    uint32
	opcode uint16
	args   []byte
	fds    []int
}

type reader struct {
	c    *net.UnixConn
	buf  []byte
	fds  []int
	oob  []byte
	data []byte
}

func newReader(c *net.UnixConn) *reader {
	return &reader{c: c, oob: make([]byte, syscall.CmsgSpace(4*28)), data: make([]byte, 4096)}
}

func (r *reader) fill(need int) error {
	for len(r.buf) < need {
		n, oobn, _, _, err := r.c.ReadMsgUnix(r.data, r.oob)
		if n > 0 {
			r.buf = append(r.buf, r.data[:n]...)
		}
		if oobn > 0 {
			if msgs, perr := syscall.ParseSocketControlMessage(r.oob[:oobn]); perr == nil {
				for _, m := range msgs {
					if fds, ferr := syscall.ParseUnixRights(&m); ferr == nil {
						r.fds = append(r.fds, fds...)
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF && len(r.buf) >= need {
				return nil
			}
			return err
		}
	}
	return nil
}

func (r *reader) next() (message, error) {
	if err := r.fill(8); err != nil {
		return message{}, err
	}
	obj := binary.LittleEndian.Uint32(r.buf[0:])
	w := binary.LittleEndian.Uint32(r.buf[4:])
	size := int(w >> 16)
	if size < 8 || size > 4096 {
		return message{}, io.ErrUnexpectedEOF
	}
	if err := r.fill(size); err != nil {
		return message{}, err
	}
	m := message{obj: obj, opcode: uint16(w), args: append([]byte(nil), r.buf[8:size]...)}
	r.buf = r.buf[size:]
	// Descriptors that arrived are handed to the message that follows them; the protocol sends
	// them with the first byte of the request that owns them.
	m.fds, r.fds = r.fds, nil
	return m, nil
}

func (m *message) closeFDs() {
	for _, fd := range m.fds {
		syscall.Close(fd)
	}
	m.fds = nil
}

// args decoding

type argReader struct {
	b   []byte
	bad bool
}

func (a *argReader) u32() uint32 {
	if len(a.b) < 4 {
		a.bad = true
		return 0
	}
	v := binary.LittleEndian.Uint32(a.b)
	a.b = a.b[4:]
	return v
}

func (a *argReader) str() string {
	n := int(a.u32())
	padded := (n + 3) &^ 3
	if n == 0 || len(a.b) < padded {
		a.bad = true
		return ""
	}
	s := string(a.b[:n-1])
	a.b = a.b[padded:]
	return s
}

// building events

func event(obj uint32, opcode uint16, args ...any) []byte {
	body := []byte{}
	for _, a := range args {
		switch v := a.(type) {
		case uint32:
			body = binary.LittleEndian.AppendUint32(body, v)
		case string:
			n := len(v) + 1
			body = binary.LittleEndian.AppendUint32(body, uint32(n))
			body = append(body, v...)
			body = append(body, 0)
			for len(body)%4 != 0 {
				body = append(body, 0)
			}
		}
	}
	out := binary.LittleEndian.AppendUint32(nil, obj)
	out = binary.LittleEndian.AppendUint32(out, uint32(8+len(body))<<16|uint32(opcode))
	return append(out, body...)
}

func writeFD(fd int, data []byte) {
	f := os.NewFile(uintptr(fd), "clipboard")
	defer f.Close()
	f.Write(data)
}
