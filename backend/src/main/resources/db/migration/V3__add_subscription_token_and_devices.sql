ALTER TABLE users ADD COLUMN subscription_token VARCHAR(64);
UPDATE users SET subscription_token = lower(hex(randomblob(16))) WHERE subscription_token IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_subscription_token ON users(subscription_token);

ALTER TABLE subscriptions ADD COLUMN device_id VARCHAR(128);
ALTER TABLE subscriptions ADD COLUMN device_name VARCHAR(128);
CREATE INDEX IF NOT EXISTS idx_subscriptions_user_device ON subscriptions(user_id, device_id);
