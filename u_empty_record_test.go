package tls

import (
	"net"
	"sync"
	"testing"
)

type emptyApplicationDataWriter interface {
	WriteEmptyApplicationData() error
}

type writeCaptureConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *writeCaptureConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n <= 0 {
		return n, err
	}

	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), b[:n]...))
	c.mu.Unlock()

	return n, err
}

func (c *writeCaptureConn) ResetWrites() {
	c.mu.Lock()
	c.writes = nil
	c.mu.Unlock()
}

func (c *writeCaptureConn) Writes() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()

	writes := make([][]byte, len(c.writes))
	for i, write := range c.writes {
		writes[i] = append([]byte(nil), write...)
	}
	return writes
}

func TestUTLSEmptyApplicationData(t *testing.T) {
	clientNetConn, serverNetConn := localPipe(t)
	recorder := &writeCaptureConn{Conn: clientNetConn}

	clientConfig := testConfig.Clone()
	clientConfig.ServerName = "example.golang"
	serverConfig := testConfig.Clone()

	clientConn := UClient(recorder, clientConfig, HelloGolang)
	serverConn := Server(serverNetConn, serverConfig)

	clientHandshakeErr := make(chan error, 1)
	go func() {
		clientHandshakeErr <- clientConn.Handshake()
	}()

	if err := serverConn.Handshake(); err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}
	if err := <-clientHandshakeErr; err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}

	recorder.ResetWrites()

	writer, ok := any(clientConn).(emptyApplicationDataWriter)
	if !ok {
		t.Fatal("*UConn does not implement WriteEmptyApplicationData")
	}
	if err := writer.WriteEmptyApplicationData(); err != nil {
		t.Fatalf("WriteEmptyApplicationData failed: %v", err)
	}

	writes := recorder.Writes()
	if len(writes) != 1 {
		t.Fatalf("captured %d writes, want 1", len(writes))
	}

	record := writes[0]
	if len(record) < recordHeaderLen {
		t.Fatalf("record too short: got %d bytes", len(record))
	}

	recordLen := int(record[3])<<8 | int(record[4])
	if len(record) != recordHeaderLen+recordLen {
		t.Fatalf("captured %d bytes, want %d", len(record), recordHeaderLen+recordLen)
	}

	plaintext, typ, err := serverConn.in.decrypt(append([]byte(nil), record...))
	if err != nil {
		t.Fatalf("decrypt record: %v", err)
	}
	if typ != recordTypeApplicationData {
		t.Fatalf("record type = %v, want %v", typ, recordTypeApplicationData)
	}
	if len(plaintext) != 0 {
		t.Fatalf("plaintext length = %d, want 0", len(plaintext))
	}
}
