export interface S3SnippetParams {
  endpoint: string;
  region: string;
  accessKeyId?: string;
  secretAccessKey?: string;
  bucket?: string;
}

export function buildS3Snippets(params: S3SnippetParams) {
  const endpoint = (params.endpoint || "https://s3.planefs.example.com").replace(/\/$/, "");
  const region = params.region || "auto";
  const ak = params.accessKeyId || "PFS_YOUR_ACCESS_KEY_ID";
  const sk = params.secretAccessKey || "YOUR_SECRET_ACCESS_KEY";
  const bucket = params.bucket || "my-bucket";

  return {
    awsCli: {
      title: "AWS CLI v2 (~/.aws/credentials & command)",
      language: "bash",
      code: `# 1. Configure a dedicated PlaneFS profile
aws configure set aws_access_key_id "${ak}" --profile planefs
aws configure set aws_secret_access_key "${sk}" --profile planefs
aws configure set region "${region}" --profile planefs
aws configure set s3.addressing_style path --profile planefs

# 2. List buckets and sync files to Telegram-backed S3
aws --profile planefs --endpoint-url "${endpoint}" s3 ls
aws --profile planefs --endpoint-url "${endpoint}" s3 cp ./archive.tar.zst s3://${bucket}/backups/archive.tar.zst
aws --profile planefs --endpoint-url "${endpoint}" s3 sync ./media s3://${bucket}/media/`,
    },
    rclone: {
      title: "~/.config/rclone/rclone.conf",
      language: "ini",
      code: `[planefs]
type = s3
provider = Other
access_key_id = ${ak}
secret_access_key = ${sk}
region = ${region}
endpoint = ${endpoint}
force_path_style = true
chunk_size = 16M
upload_concurrency = 4
no_check_bucket = true

# Test mount or copy:
# rclone ls planefs:${bucket}
# rclone copy ./photos planefs:${bucket}/photos --progress`,
    },
    restic: {
      title: "Restic Encrypted Backup Repository",
      language: "bash",
      code: `export AWS_ACCESS_KEY_ID="${ak}"
export AWS_SECRET_ACCESS_KEY="${sk}"
export AWS_DEFAULT_REGION="${region}"
export RESTIC_REPOSITORY="s3:${endpoint}/${bucket}/restic-repo"
export RESTIC_PASSWORD="change-me-strong-passphrase"

# Initialize repository & run incremental backup
restic init
restic backup /srv/data --pack-size 16
restic snapshots`,
    },
    boto3: {
      title: "Python (boto3)",
      language: "python",
      code: `import boto3
from botocore.config import Config

s3 = boto3.client(
    "s3",
    endpoint_url="${endpoint}",
    aws_access_key_id="${ak}",
    aws_secret_access_key="${sk}",
    region_name="${region}",
    config=Config(s3={"addressing_style": "path"}, signature_version="s3v4"),
)

print("Buckets:", [b["Name"] for b in s3.list_buckets()["Buckets"]])
s3.upload_file("dataset.parquet", "${bucket}", "datasets/dataset.parquet")`,
    },
    s3fs: {
      title: "s3fs-fuse (Linux / macOS Mount)",
      language: "bash",
      code: `# Store credentials securely
echo "${ak}:${sk}" > ~/.passwd-planefs
chmod 600 ~/.passwd-planefs

# Mount PlaneFS bucket as a local POSIX filesystem
mkdir -p ~/mnt/${bucket}
s3fs ${bucket} ~/mnt/${bucket} \\
  -o passwd_file=~/.passwd-planefs \\
  -o url=${endpoint} \\
  -o use_path_request_style \\
  -o multipart_size=16 \\
  -o parallel_count=4`,
    },
    cyberduck: {
      title: "Cyberduck / Mountain Duck Connection Profile",
      language: "yaml",
      code: `Protocol:       Amazon S3 (Path-Style / Custom Endpoint)
Server:         ${endpoint.replace(/^https?:\/\//, "")}
Port:           ${endpoint.startsWith("https://") ? "443" : "80"}
Access Key ID:  ${ak}
Secret Key:     ${sk}
Region:         ${region}
Path:           /${bucket}
TLS / HTTPS:    ${endpoint.startsWith("https://") ? "Enabled" : "Disabled (Local Dev)"}`,
    },
  };
}

export function buildVpsProcessorCompose(jwksUrl: string): string {
  return `# Deploy this on any $3-5/mo VPS to unlock 2 GiB/chunk MTProto streaming,
# zero-CPU-limit uploads, and 1 KiB exact Range seeking behind Cloudflare Free!
services:
  planefs-engine:
    image: ghcr.io/planefs/planefs-engine:latest
    restart: unless-stopped
    environment:
      PORT: "8080"
      RUST_LOG: "info,planefs_engine=debug"
      # Verifies short-lived EdDSA JWTs minted by Better Auth on your Control Plane
      PLANEFS_JWKS_URL: "${jwksUrl}"
      # Optional: Telegram MTProto credentials from https://my.telegram.org
      TELEGRAM_API_ID: "\${TELEGRAM_API_ID:-}"
      TELEGRAM_API_HASH: "\${TELEGRAM_API_HASH:-}"
    expose:
      - "8080"

  cloudflared:
    image: cloudflare/cloudflared:latest
    restart: unless-stopped
    command: tunnel --no-autoupdate run
    environment:
      TUNNEL_TOKEN: "\${CLOUDFLARE_TUNNEL_TOKEN}"
    depends_on:
      - planefs-engine

# Next steps:
# 1. Point your Cloudflare Tunnel public hostname (e.g. https://engine-eu.yourdomain.com)
#    to http://planefs-engine:8080 and protect it with a Cloudflare Access Service Token.
# 2. Register https://engine-eu.yourdomain.com in PlaneFS -> Super Admin -> Processor Nodes.`;
}
