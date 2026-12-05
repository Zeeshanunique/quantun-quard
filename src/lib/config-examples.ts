import type { ConfigKind } from "./config-scan";

export const CONFIG_EXAMPLES: Record<ConfigKind, { filename: string; content: string }> = {
  nginx: {
    filename: "nginx.conf",
    content: `server {
    listen 443 ssl;
    server_name example.com;

    ssl_certificate     /etc/ssl/example.crt;
    ssl_certificate_key /etc/ssl/example.key;

    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ecdh_curve prime256v1:secp384r1;
}
`,
  },
  apache: {
    filename: "ssl.conf",
    content: `<VirtualHost *:443>
    ServerName example.com
    SSLEngine on
    SSLCertificateFile /etc/ssl/example.crt
    SSLCertificateKeyFile /etc/ssl/example.key

    SSLProtocol -all +TLSv1.2
    SSLOpenSSLConfCmd Curves prime256v1
</VirtualHost>
`,
  },
  haproxy: {
    filename: "haproxy.cfg",
    content: `global
    ssl-default-bind-options ssl-min-ver TLSv1.0 no-tlsv13
    ssl-default-bind-curves prime256v1:secp384r1

frontend https
    bind :443 ssl crt /etc/haproxy/certs/example.pem
    default_backend app
`,
  },
  sshd: {
    filename: "sshd_config",
    content: `Port 22
HostKey /etc/ssh/ssh_host_ed25519_key
KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1
PermitRootLogin no
`,
  },
  terraform: {
    filename: "main.tf",
    content: `resource "tls_private_key" "api" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_private_key" "edge" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "aws_acm_certificate" "site" {
  domain_name       = "example.com"
  validation_method = "DNS"
}

resource "aws_lb_listener" "https" {
  port       = 443
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2016-08"
}

resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1"
  }
}
`,
  },
};
