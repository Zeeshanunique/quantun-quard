const crypto = require('crypto');
const https = require('https');

const { publicKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 4096,
});
const ecdh = crypto.createECDH('prime256v1');
const checksum = crypto.createHash('md5');
const dh = crypto.createDiffieHellman(2048);
const server = https.createServer({ minVersion: 'TLSv1' });
