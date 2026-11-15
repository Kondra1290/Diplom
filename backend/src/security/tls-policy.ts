export const TLS12_AEAD_CIPHERS = [
  'ECDHE-RSA-AES256-GCM-SHA384',
  'ECDHE-RSA-AES128-GCM-SHA256',
  'ECDHE-RSA-CHACHA20-POLY1305',
].join(':');

export const TLS12_AEAD_SERVER_OPTIONS = {
  minVersion: 'TLSv1.2' as const,
  ciphers: TLS12_AEAD_CIPHERS,
  honorCipherOrder: true as const,
};
