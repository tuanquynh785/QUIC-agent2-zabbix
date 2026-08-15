#!/bin/bash
go mod init zabbix-quic-proxy
go get github.com/quic-go/quic-go@latest
go mod tidy
echo "Dependencies loaded."
