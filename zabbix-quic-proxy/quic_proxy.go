package main

import (
	"context"
	"crypto/tls"
	"flag"
	"io"
	"log"
	"net"
	"sync"

	"github.com/quic-go/quic-go"
)

var (
	quicPort   = flag.String("port", "10051", "Cổng UDP cho QUIC")
	zabbixPort = flag.String("zport", "10051", "Cổng TCP Zabbix Server")
	mode       = flag.String("mode", "both", "Chế độ: active, passive, hoặc both")
)

func main() {
	flag.Parse()

	// 1. Cấu hình Chứng chỉ TLS 1.3 đầy đủ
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
	log.Printf("QUIC Gateway Proxy L4 đang lắng nghe trên 0.0.0.0:%s (UDP)\n", *quicPort)

	for {
		sess, err := listener.Accept(context.Background())
		if err != nil {
			log.Printf("Lỗi accept session: %v", err)
			continue
		}

		if *mode == "active" || *mode == "both" {
			go handleActive(sess)
		}
		if *mode == "passive" || *mode == "both" {
			go handlePassive(sess)
		}
	}
}

func handleActive(sess quic.Connection) {
	for {
		stream, err := sess.AcceptStream(context.Background())
		if err != nil {
			log.Printf("Session %s đóng stream: %v", sess.RemoteAddr().String(), err)
			return
		}
		go proxyStreamToZabbix(stream)
	}
}

func handlePassive(quicConn quic.Connection) {
	ln, err := net.Listen("tcp", "0.0.0.0:"+*zabbixPort)
	if err != nil {
		log.Printf("Lỗi khởi tạo passive listener: %v", err)
		return
	}
	defer ln.Close()

	for {
		tcpConn, err := ln.Accept()
		if err != nil {
			log.Printf("Lỗi accept tcp connection: %v", err)
			continue
		}
		stream, err := quicConn.OpenStreamSync(context.Background())
		if err != nil {
			log.Printf("Lỗi open quic stream: %v", err)
			tcpConn.Close()
			continue
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			io.Copy(tcpConn, stream)
			tcpConn.Close()
		}()
		go func() {
			defer wg.Done()
			io.Copy(stream, tcpConn)
			stream.Close()
		}()
		wg.Wait()
	}
}

func proxyStreamToZabbix(quicStream quic.Stream) {
	defer quicStream.Close()
	tcpConn, err := net.Dial("tcp", "127.0.0.1:"+*zabbixPort)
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
		tcpConn.Close()
	}()
	go func() {
		defer wg.Done()
		io.Copy(quicStream, tcpConn)
	}()
	wg.Wait()
}
