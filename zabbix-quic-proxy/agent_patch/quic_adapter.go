package transport

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// QUICConnWrapper biến quic.Stream thành net.Conn hợp lệ cho Agent 2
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

// GetQUICStream khởi tạo hoặc tái sử dụng phiên QUIC hiện tại
// Agent sử dụng session này làm tunnel chung cho tất cả các request
func GetQUICStream(serverAddr string, tlsConf *tls.Config) (net.Conn, error) {
	quicMutex.Lock()
	defer quicMutex.Unlock()
	ctx := context.Background()

	// Thiết lập session nếu chưa có hoặc đã bị đóng
	if quicSession == nil || quicSession.Context().Err() != nil {
		sess, err := quic.DialAddr(ctx, serverAddr, tlsConf, &quic.Config{
			KeepAlivePeriod: 10 * time.Second, // Giữ kết nối qua NAT
		})
		if err != nil {
			return nil, err
		}
		quicSession = sess
		
		// Khởi chạy goroutine lắng nghe Passive Checks từ Proxy trả về
		go handlePassiveFromProxy(sess)
	}

	// Mở stream mới cho Active Checks
	stream, err := quicSession.OpenStreamSync(ctx)
	if err != nil {
		quicSession = nil // Reset session nếu lỗi
		return nil, err
	}

	return &QUICConnWrapper{
		stream: stream,
		sess:   quicSession,
	}, nil
}

// Lắng nghe các stream được Proxy mở (dành cho Passive Checks)
func handlePassiveFromProxy(sess quic.Connection) {
	for {
		stream, err := sess.AcceptStream(context.Background())
		if err != nil {
			// Session đóng, goroutine thoát
			return
		}
		
		// Xử lý stream Passive (đẩy vào bộ xử lý Listener của Agent)
		// Lưu ý: Phần này cần tích hợp với Listener nội bộ của Zabbix Agent 2
		// Ở đây chỉ demo việc nhận kết nối và chuyển tiếp nếu Agent có Listener TCP nội bộ
		go forwardToLocalAgentListener(stream)
	}
}

func forwardToLocalAgentListener(quicStream quic.Stream) {
	defer quicStream.Close()
	// Dial vào cổng Passive nội bộ của Agent (mặc định 10050)
	tcpConn, err := net.Dial("tcp", "127.0.0.1:10050")
	if err != nil {
		return
	}
	defer tcpConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(tcpConn, quicStream)
	}()
	go func() {
		defer wg.Done()
		io.Copy(quicStream, tcpConn)
	}()
	wg.Wait()
}
