package transport

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

type QUICConnWrapper struct {
	stream quic.Stream
	sess   quic.Connection
}

func (w *QUICConnWrapper) Read(b []byte) (n int, err error)   { return w.stream.Read(b) }
func (w *QUICConnWrapper) Write(b []byte) (n int, err error)  { return w.stream.Write(b) }
func (w *QUICConnWrapper) Close() error                       { return w.stream.Close() }
func (w *QUICConnWrapper) LocalAddr() net.Addr                { return w.sess.LocalAddr() }
func (w *QUICConnWrapper) RemoteAddr() net.Addr               { return w.sess.RemoteAddr() }
func (w *QUICConnWrapper) SetDeadline(t time.Time) error      { return w.stream.SetDeadline(t) }
func (w *QUICConnWrapper) SetReadDeadline(t time.Time) error  { return w.stream.SetReadDeadline(t) }
func (w *QUICConnWrapper) SetWriteDeadline(t time.Time) error { return w.stream.SetWriteDeadline(t) }

var (
	quicSession quic.Connection
	quicMutex   sync.Mutex
)

func GetQUICStream(serverAddr string, tlsConf *tls.Config) (net.Conn, error) {
	quicMutex.Lock()
	defer quicMutex.Unlock()
	ctx := context.Background()

	if quicSession == nil || quicSession.Context().Err() != nil {
		sess, err := quic.DialAddr(ctx, serverAddr, tlsConf, &quic.Config{
			KeepAlivePeriod: 10 * time.Second,
		})
		if err != nil {
			return nil, err
		}
		quicSession = sess
	}

	stream, err := quicSession.OpenStreamSync(ctx)
	if err != nil {
		quicSession = nil
		return nil, err
	}

	return &QUICConnWrapper{
		stream: stream,
		sess:   quicSession,
	}, nil
}
