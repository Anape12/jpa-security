-- Disposable test environment only. These credentials must never be used in deployment.
CREATE DATABASE security_data CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE DATABASE security_vault CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE USER 'data_app'@'%' IDENTIFIED BY 'integration-data-only';
CREATE USER 'vault_app'@'%' IDENTIFIED BY 'integration-vault-only';
GRANT SELECT, INSERT, UPDATE, DELETE ON security_data.* TO 'data_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON security_vault.* TO 'vault_app'@'%';
