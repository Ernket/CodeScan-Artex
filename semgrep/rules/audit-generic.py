# 硬编码凭证规则的测试样本
# 这条规则是 generic（正则），正反例都在同一个文件里靠注释标注。
# 注意：注释必须写在被测行的"上一行"，写在行尾会让标注错位到下一行。

# ruleid: audit.generic.hardcoded-secret
DB_PASSWORD = "P@ssw0rd_2024!"

# ruleid: audit.generic.hardcoded-secret
API_KEY = "sk-live-9f8a7b6c5d4e3f2a"

# ok: audit.generic.hardcoded-secret
password = "changeme"

# ok: audit.generic.hardcoded-secret
secret = "xxxxxxxxxxxx"

# ok: audit.generic.hardcoded-secret
token = "${JWT_SECRET}"

# ok: audit.generic.hardcoded-secret
api_key = "your_api_key_here"

# ok: audit.generic.hardcoded-secret
password = "example"

# 私钥 / 云密钥：两条规则各管一类，变量名特意避开 hardcoded-secret 的关键字，
# 否则同一行会被两条规则同时命中，--test 会报 unexpected match。
# ruleid: audit.generic.private-key
BEGIN = "-----BEGIN RSA PRIVATE KEY-----"

# ruleid: audit.generic.private-key
BEGIN_OPENSSH = "-----BEGIN OPENSSH PRIVATE KEY-----"

# ok: audit.generic.private-key
CERT = "-----BEGIN CERTIFICATE-----"

# ruleid: audit.generic.aws-access-key
CLOUD_ID = "AKIA2E4F6G8J0K1M3P5Q"

# ok: audit.generic.aws-access-key
DOC_ID = "AKIAIOSFODNN7EXAMPLE"

# ── 厂商前缀令牌：变量名特意避开 token / key / secret 关键字，否则同一行会被
#    hardcoded-secret 同时命中，--test 会报 unexpected match。

# ruleid: audit.generic.token-format
GH = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"

# ruleid: audit.generic.token-format
SLACK = "xoxb-1234567890-abcdefghij"

# ruleid: audit.generic.token-format
GOOGLE = "AIzaSyA1234567890abcdefghijklmnopqrstuv"

# ruleid: audit.generic.token-format
STRIPE = "sk_live_51H8xYzAbCdEfGhIjKlM"

# ruleid: audit.generic.token-format
HOOK = "https://hooks.slack.com/services/T0000000/B0000000/abcdefghijklmnop"

# ok: audit.generic.token-format
GH_SAMPLE = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# ok: audit.generic.token-format
SLACK_DOC = "xoxb-1234567890-1234567890-placeholder"

# ── 带凭据的连接串 ──────────────────────────────────────────────

# ruleid: audit.generic.db-uri-credentials
DSN = "postgres://app:S3cretPwd9@db.internal:5432/app"

# ok: audit.generic.db-uri-credentials
DSN_DOC = "postgres://user:password@localhost:5432/db"

# 新增键名形态：secret_key / client_secret / DB_PASS 都带引号命中；
# bypass 这类包含 pass 子串的键名不算凭证。
# ruleid: audit.generic.hardcoded-secret
secret_key = "7f3a9c2e8b1d4f6a"

# ruleid: audit.generic.hardcoded-secret
client_secret = "a9b8c7d6e5f4a3b2"

# ok: audit.generic.hardcoded-secret
bypass = "this_is_not_a_secret_value"
