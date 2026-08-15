#!/bin/bash
# Tạo CA
openssl genrsa -out ca.key 2048
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 -out ca.crt -subj "/CN=Zabbix-QUIC-CA"

# Tạo chứng chỉ cho Proxy (Server)
openssl genrsa -out proxy.key 2048
openssl req -new -key proxy.key -out proxy.csr -subj "/CN=quic-proxy"
openssl x509 -req -in proxy.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out proxy.crt -days 3650 -sha256

# Tạo chứng chỉ cho Agent (Client)
openssl genrsa -out agent.key 2048
openssl req -new -key agent.key -out agent.csr -subj "/CN=zabbix-agent"
openssl x509 -req -in agent.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out agent.crt -days 3650 -sha256

echo "Đã tạo chứng chỉ thành công!"
