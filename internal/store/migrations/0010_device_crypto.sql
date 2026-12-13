-- How each device's last gateway connection was secured (TLS version,
-- key exchange, cipher, certificate algorithm, agent FIPS 140-3 mode).
-- Filled on the next connection; '{}' until then.
ALTER TABLE devices ADD COLUMN crypto jsonb NOT NULL DEFAULT '{}';
