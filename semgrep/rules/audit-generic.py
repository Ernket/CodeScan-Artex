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

# PGP 私钥块（private-key 规则）
# ruleid: audit.generic.private-key
PGP_BEGIN = "-----BEGIN PGP PRIVATE KEY BLOCK-----"

# OpenAI / Anthropic 令牌（变量名避开 token/key/secret，避免同时命中 hardcoded-secret）
# ruleid: audit.generic.token-format
OPENAI_PROJ = "sk-proj-1234567890abcdefghijklmnop"
# ruleid: audit.generic.token-format
OPENAI_LEGACY = "sk-1234567890abcdefghijklmnopqrstuvwxyz"
# ruleid: audit.generic.token-format
ANTHROPIC = "sk-ant-api03-1234567890abcdefghijklmnop"

# 连接串：空用户名、https basic、JDBC 分号/查询参数形态
# ruleid: audit.generic.db-uri-credentials
REDIS_EMPTY_USER = "redis://:S3cretPwd9@cache.internal:6379/0"
# ruleid: audit.generic.db-uri-credentials
HTTPS_BASIC = "https://app:S3cretPwd9@api.internal/v1"
# ruleid: audit.generic.db-uri-credentials
JDBC_MSSQL = "jdbc:sqlserver://db.internal:1433;databaseName=app;password=S3cretPwd9"
# ruleid: audit.generic.db-uri-credentials
JDBC_MYSQL = "jdbc:mysql://db.internal/app?user=app&password=S3cretPwd9"
# ok: audit.generic.db-uri-credentials
JDBC_MSSQL_SAFE = "jdbc:sqlserver://db.internal;password=${DB_PASS}"
# ok: audit.generic.db-uri-credentials
REDIS_SAFE = "redis://:password@cache.internal:6379/0"
# ruleid: audit.generic.db-uri-credentials
JDBC_PG_QUERY = "jdbc:postgresql://db.internal/app?password=S3cretPwd9"

# ── 新增键名与 7 位引号值 ─────────────────────────────────────────
# ruleid: audit.generic.hardcoded-secret
secret_key_base = "7f3a9c2e8b1d4f6a"
# ruleid: audit.generic.hardcoded-secret
AWS_ACCESS_KEY_ID = "AbCdEfGh12345678"
# ruleid: audit.generic.hardcoded-secret
private_key_id = "a1b2c3d4e5f6g7h8"
# ruleid: audit.generic.hardcoded-secret
access_key_id = "a1b2c3d4e5f6g7h8"
# ruleid: audit.generic.hardcoded-secret
password = "hunter2"
# ok: audit.generic.hardcoded-secret
password = "password123"

# ── 新 scheme / Oracle thin / 占位符锚定 bug 修复 ──────────────────
# ruleid: audit.generic.db-uri-credentials
DSN_PSYCOPG = "postgresql+psycopg2://app:S3cretPwd9@db.internal:5432/app"
# ruleid: audit.generic.db-uri-credentials
DSN_PYMYSQL = "mysql+pymysql://app:S3cretPwd9@db.internal/app"
# ruleid: audit.generic.db-uri-credentials
DSN_REDIS_TLS = "rediss://:S3cretPwd9@cache.internal:6379/0"
# ruleid: audit.generic.db-uri-credentials
DSN_MARIADB = "mariadb://app:S3cretPwd9@db.internal/app"
# ruleid: audit.generic.db-uri-credentials
DSN_CLICKHOUSE = "clickhouse://app:S3cretPwd9@ch.internal:8123/default"
# ok: audit.generic.db-uri-credentials
DSN_ORACLE_THIN = "jdbc:oracle:thin:@db.internal:1521:XE"
# ruleid: audit.generic.db-uri-credentials
DSN_ORACLE_THIN_USER = "jdbc:oracle:thin:scott/tiger@db.internal:1521:XE"
# ruleid: audit.generic.db-uri-credentials
DSN_REAL1 = "postgres://app:Password123@db.internal/app"
# ruleid: audit.generic.db-uri-credentials
DSN_REAL2 = "postgres://app:secret123@db.internal/app"
# ok: audit.generic.db-uri-credentials
DSN_OK1 = "postgres://user:password@localhost:5432/db"
# ok: audit.generic.db-uri-credentials
DSN_OK2 = "postgres://user:pass@localhost:5432/db"
# ok: audit.generic.db-uri-credentials
DSN_OK3 = "redis://:secret@cache.internal:6379/0"
# ok: audit.generic.db-uri-credentials
DSN_OK4 = "postgres://user:${DB_PASS}@db.internal/app"

# ── 占位符锚定 / 最小长度 6 / 弱值排除 ────────────────────────────
# ruleid: audit.generic.hardcoded-secret
password = "$ecret123"
# ruleid: audit.generic.hardcoded-secret
password = "exampleProd!"
# ruleid: audit.generic.hardcoded-secret
password = "nullifyMe"
# ruleid: audit.generic.hardcoded-secret
password = "test12345"
# ruleid: audit.generic.hardcoded-secret
password = "S3cret"
# ok: audit.generic.hardcoded-secret
password = "abc123"
# ok: audit.generic.hardcoded-secret
password = "$DB_PASS"
# ok: audit.generic.hardcoded-secret
password = "{{ password }}"
# ok: audit.generic.hardcoded-secret
password = "<password>"
# ok: audit.generic.hardcoded-secret
password = "%DB_PASS%"
# ok: audit.generic.hardcoded-secret
password = "xxxxxx"
# ok: audit.generic.hardcoded-secret
password = "null"

# ── Oracle thin 凭据/占位符与密码含 / ──────────────────────────────
# ok: audit.generic.db-uri-credentials
DSN_ORACLE_PLACEHOLDER = "jdbc:oracle:thin:${DB_USER}/${DB_PASS}@db.internal:1521:XE"
# ok: audit.generic.db-uri-credentials
DSN_ORACLE_TEMPLATE = "jdbc:oracle:thin:{{user}}/{{pass}}@db.internal:1521:XE"
# ok: audit.generic.db-uri-credentials
DSN_ORACLE_PLACEHOLDER2 = "jdbc:oracle:thin:scott/${DB_PASS}@db.internal:1521:XE"
# ruleid: audit.generic.db-uri-credentials
DSN_SLASH_CREDS = "postgres://app:S3cret/Pwd9@db.internal:5432/app"
# ok: audit.generic.db-uri-credentials
DSN_NO_CREDS = "postgres://db.internal:5432/app"
# ok: audit.generic.db-uri-credentials
DSN_AT_IN_QUERY = "https://example.com:443/api?email=a@b.com"
# ok: audit.generic.db-uri-credentials
DSN_TEMPLATE = "postgres://{{user}}:{{pass}}@db.internal/app"
# ok: audit.generic.db-uri-credentials
DSN_TEMPLATE_ANGLE = "postgres://<user>:<pass>@db.internal/app"

# ── 新增厂商前缀令牌（变量名避开 token/key/secret）──────────────────
# ruleid: audit.generic.token-format
STRIPE_RESTRICTED = "rk_live_51H8xYzAbCdEfGhIjKlM"
# ruleid: audit.generic.token-format
STRIPE_WEBHOOK = "whsec_abcdefghijklmnopqrst"
# ruleid: audit.generic.token-format
SLACK_APP = "xapp-1-abcdefghijklmnopqrst"
# ruleid: audit.generic.token-format
GOOGLE_OAUTH = "GOCSPX-abcdefghijklmnopqrst"
# ruleid: audit.generic.token-format
DO_OP = "dop_v1_0123456789abcdef0123"
# ruleid: audit.generic.token-format
HF_MODEL = "hf_abcdefghijklmnopqrst"
# ruleid: audit.generic.token-format
SQUARE_ACCESS = "sq0atp-abcdefghijklmnopqrst"
# ruleid: audit.generic.token-format
SHOPIFY_ADMIN = "shpat_0123456789abcdef0123"
# ruleid: audit.generic.token-format
NEWRELIC_ID = "NRAK-ABCDEFGHIJKLMNOPQRST"
# ruleid: audit.generic.token-format
MAILGUN_KEY = "key-0123456789abcdef0123"
# ruleid: audit.generic.token-format
DATABRICKS_API = "dapi0123456789abcdef0123"
# ruleid: audit.generic.token-format
DATABRICKS_APP = "dapp0123456789abcdef0123"
# ruleid: audit.generic.token-format
DISCORD_HOOK = "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123"
# ruleid: audit.generic.token-format
TELEGRAM_BOT = "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
