package main

import (
	"context"
	"crypto/tls"
	"flag"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

var (
	quicPort   = flag.String("port", "10051", "Cổng UDP cho QUIC Proxy lắng nghe")
	zabbixPort = flag.String("zport", "10051", "Cổng TCP của Zabbix Server (Active) hoặc cổng Proxy lắng nghe (Passive)")
	mode       = flag.String("mode", "both", "Chế độ: active, passive, hoặc both")
)

// RoutingTable lưu trữ các kết nối QUIC từ Agent dựa trên IP của Agent.
// Dùng cho Passive Checks: Server gọi xuống Proxy, Proxy tra bảng tìm QUIC Connection của Agent.
type RoutingTable struct {
	sync.RWMutex
	connections map[string]quic.Connection
}

var routingTable = &RoutingTable{
	connections: make(map[string]quic.Connection),
}

func main() {
	flag.Parse()

	// 1. Cấu hình Chứng chỉ TLS 1.3
	cert, err := tls.LoadX509KeyPair("proxy.crt", "proxy.key")
	if err != nil {
		log.Fatalf("Lỗi load chứng chỉ: %v", err)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"zabbix-quic"},
	}

	// 2. Lắng nghe UDP QUIC
	listener, err := quic.ListenAddr("0.0.0.0:"+*quicPort, tlsConfig, nil)
	if err != nil {
		log.Fatalf("Lỗi khởi tạo QUIC listener: %v", err)
	}
	log.Printf("QUIC Gateway Proxy đang lắng nghe trên 0.0.0.0:%s (UDP)\n", *quicPort)

	// Khởi chạy TCP Listener cho Passive Checks nếu được cấu hình
	if *mode == "passive" || *mode == "both" {
		go handlePassiveListener()
	}

	// 3. Xử lý các kết nối QUIC đến từ Agent
	for {
		sess, err := listener.Accept(context.Background())
		if err != nil {
			log.Printf("Lỗi accept session: %v", err)
			continue
		}

		// Đăng ký Agent vào Routing Table (Lấy IP bỏ Port)
		remoteAddr := sess.RemoteAddr().String()
		agentIP := strings.Split(remoteAddr, ":")[0]

		routingTable.Lock()
		routingTable.connections[agentIP] = sess
		routingTable.Unlock()
		log.Printf("Agent đã kết nối và đăng ký: %s", agentIP)

		// Xử lý Active Checks (Agent chủ động mở stream đẩy dữ liệu lên Server)
		if *mode == "active" || *mode == "both" {
			go handleActiveStreams(sess, agentIP)
		}
	}
}

// Xử lý luồng Active: Agent gửi lên -> Proxy đẩy vào TCP Zabbix Server
func handleActiveStreams(sess quic.Connection, agentIP string) {
	defer func() {
		routingTable.Lock()
		delete(routingTable.connections, agentIP)
		routingTable.Unlock()
		log.Printf("Agent ngắt kết nối: %s", agentIP)
	}()

	for {
		stream, err := sess.AcceptStream(context.Background())
		if err != nil {
			log.Printf("Session của %s đóng stream: %v", agentIP, err)
			return
		}
		go proxyStreamToZabbix(stream)
	}
}

// Chuyển tiếp stream Active vào Zabbix Server
func proxyStreamToZabbix(quicStream quic.Stream) {
	defer quicStream.Close()
	// Dial tới Zabbix Server nội bộ
	tcpConn, err := net.DialTimeout("tcp", "127.0.0.1:"+*zabbixPort, 5*time.Second)
	if err != nil {
		log.Printf("Lỗi kết nối tới Zabbix Server: %v", err)
		return
	}
	defer tcpConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(tcpConn, quicStream)
		tcpConn.Close() // Đóng TCP write khi QUIC stream đóng
	}()
	go func() {
		defer wg.Done()
		io.Copy(quicStream, tcpConn)
		quicStream.Close() // Đóng QUIC write khi TCP đóng
	}()
	wg.Wait()
}

// Xử lý luồng Passive: Lắng nghe Zabbix Server gọi TCP -> Proxy tìm QUIC đẩy xuống Agent
func handlePassiveListener() {
	// Giả lập như một Agent, lắng nghe cổng Zabbix Passive
	ln, err := net.Listen("tcp", "0.0.0.0:10050") // Zabbix Server thường gọi xuống port 10050
	if err != nil {
		log.Fatalf("Lỗi khởi tạo TCP listener cho Passive: %v", err)
	}
	defer ln.Close()
	log.Printf("Proxy đang lắng nghe Passive Checks từ Server trên 0.0.0.0:10050 (TCP)")

	for {
		tcpConn, err := ln.Accept()
		if err != nil {
			log.Printf("Lỗi accept tcp connection từ Zabbix Server: %v", err)
			continue
		}

		go func(conn net.Conn) {
			defer conn.Close()
			
			// Trong mô hình chuẩn, cần phân tích gói tin để biết Server đang muốn query Agent nào.
			// Ở môi trường mạng phức tạp, IP nguồn của Zabbix Server kết nối tới Proxy không chứa IP Agent.
			// (Ghi chú thiết kế: Trong thực tế triển khai, Proxy cần cấu hình Zabbix Server gửi Interface IP 
			// hoặc Proxy cần đọc header Zabbix Protocol để biết Host IP mục tiêu).
			// Giả định đơn giản cho Giai đoạn 1: Server cấu hình IP của Agent chính là IP của Agent đã đăng ký.
			
			// Tìm Agent trong Routing Table (Cần logic xác định target IP từ kết nối TCP - ở đây là giả định)
			// Vì Zabbix Server kết nối đến Proxy, ta cần một cơ chế biết Server đang query Agent nào.
			// Cách đơn giản nhất nếu 1 Proxy - 1 Agent:
			routingTable.RLock()
			var targetSess quic.Connection
			for _, sess := range routingTable.connections {
				targetSess = sess
				break // Lấy agent đầu tiên (Chỉ đúng nếu Proxy là 1-1 với Agent)
			}
			routingTable.RUnlock()

			if targetSess == nil {
				log.Printf("Không tìm thấy Agent nào kết nối QUIC để forward Passive Check")
				return
			}

			stream, err := targetSess.OpenStreamSync(context.Background())
			if err != nil {
				log.Printf("Lỗi mở QUIC stream xuống Agent: %v", err)
				return
			}
			defer stream.Close()

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				io.Copy(conn, stream)
			}()
			go func() {
				defer wg.Done()
				io.Copy(stream, conn)
			}()
			wg.Wait()
		}(tcpConn)
	}
}
