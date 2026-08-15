package serverconnector

import (
	"crypto/tls"
	"net"
	"time"

	"zabbix.com/internal/transport"
)

var Options struct {
	TransportMode string `conf:"optional,default=tcp"`
	QUICServer    string `conf:"optional"`
}

func CustomDial(address string, timeout time.Duration) (net.Conn, error) {
	if Options.TransportMode == "quic" {
		tlsConfig := &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true, // Khuyến cáo cấp cert thật trên production
			NextProtos:         []string{"zabbix-quic"},
		}
		return transport.GetQUICStream(Options.QUICServer, tlsConfig)
	}

	dialer := &net.Dialer{Timeout: timeout}
	return dialer.Dial("tcp", address)
}
