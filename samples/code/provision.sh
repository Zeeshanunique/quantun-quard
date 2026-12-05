#!/bin/sh
# Generates the service keys.
openssl genrsa -out service.key 2048
openssl req -new -newkey rsa:3072 -nodes -keyout api.key -out api.csr
openssl ecparam -name prime256v1 -genkey -out ec.key
