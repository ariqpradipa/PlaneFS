# PlaneFS Declarative NixOS Module (Supports Minimal & Fullstack Bare-Metal VMs)
#
# Usage in /etc/nixos/configuration.nix (or flake.nix):
#   imports = [ /path/to/planefs/deploy/systemd/nixos/module.nix ];
#   services.planefs = {
#     enable = true;
#     profile = "minimal"; # or "fullstack"
#     sourceDir = "/opt/planefs";
#     environmentFile = "/etc/planefs/planefs.env"; # 0600 file containing BETTER_AUTH_SECRET & MASTER_ENCRYPTION_KEY
#     domain = "storage.example.com";
#     gatewayBindIp = "127.0.0.1"; # Set to LAN / WireGuard / Tailscale IP for NFS/SMB/iSCSI
#   };

{ config, lib, pkgs, ... }:

let
  cfg = config.services.planefs;
  isFullstack = cfg.profile == "fullstack";
  enableEngine = cfg.enableEngine || isFullstack;
  enableNfs = cfg.enableNfs || isFullstack;
  enableIscsi = cfg.enableIscsi || isFullstack;
  enableSmb = cfg.enableSmb || isFullstack;
  enableGateway = enableNfs || enableIscsi;
  usePrebuiltServer = cfg.serverBin != null;
  resolvedWebDist =
    if cfg.webDistDir != null then cfg.webDistDir
    else if usePrebuiltServer then "/opt/planefs/web-dist"
    else "${cfg.sourceDir}/apps/web/dist";
  resolvedSmbSync =
    if cfg.smbSyncScript != null then cfg.smbSyncScript
    else if usePrebuiltServer then "/usr/local/bin/planefs-sync-smb"
    else "${cfg.sourceDir}/deploy/docker/smb/sync-smb.py";
in
{
  options.services.planefs = {
    enable = lib.mkEnableOption "PlaneFS bare-metal S3/WebDAV/FUSE/NFS/SMB/iSCSI server";

    profile = lib.mkOption {
      type = lib.types.enum [ "minimal" "fullstack" ];
      default = "minimal";
      description = ''
        minimal:   Single Bun + SQLite WAL process (~65-100 MB RAM) serving S3, WebDAV, Streaming, MCP & Console UI.
        fullstack: Adds Rust planefs-engine, planefs-gateway (NFSv3+TLS & iSCSI+NVMe WAL), and native Samba SMB 3.1.1.
      '';
    };

    sourceDir = lib.mkOption {
      type = lib.types.path;
      default = "/opt/planefs";
      description = "Checkout directory containing PlaneFS monorepo (only needed when serverBin is null).";
    };

    serverBin = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/usr/local/bin/planefs-server";
      description = "Optional path to pre-built standalone planefs-server binary from GitHub Releases (eliminates Bun runtime & sourceDir requirement).";
    };

    webDistDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/opt/planefs/web-dist";
      description = "Path to pre-built Console SPA dist directory (defaults to /opt/planefs/web-dist when serverBin is set, else <sourceDir>/apps/web/dist).";
    };

    smbSyncScript = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/usr/local/bin/planefs-sync-smb";
      description = "Path to sync-smb.py controller script (defaults to /usr/local/bin/planefs-sync-smb when serverBin is set).";
    };

    dataDir = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/planefs";
      description = "Persistent data, SQLite WAL, local LRU cache, and iSCSI NVMe WAL root directory.";
    };

    environmentFile = lib.mkOption {
      type = lib.types.path;
      default = "/etc/planefs/planefs.env";
      description = "Mode-0600 env file containing BETTER_AUTH_SECRET, MASTER_ENCRYPTION_KEY, and optional PLANEFS_GATEWAY_TOKEN.";
    };

    domain = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "storage.example.com";
      description = "Public HTTPS domain for BETTER_AUTH_URL and optional Caddy reverse proxy.";
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 9000;
      description = "HTTP listen port for PlaneFS core server.";
    };

    host = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
      description = "Listen host for PlaneFS core server (127.0.0.1 behind Caddy/Nginx, or 0.0.0.0 on LAN).";
    };

    gatewayBindIp = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
      description = "Bind IP for raw TCP protocols (NFSv3 :2049, SMB3 :445, iSCSI :3260). Keep on LAN/WireGuard/Tailscale, never public WAN!";
    };

    enableEngine = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable Rust planefs-engine sidecar (PFENC1 seek, Reed-Solomon, FFmpeg thumbnails).";
    };

    enableNfs = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable pure-Rust NFSv3 + RFC 9289 TLS gateway on TCP/2049.";
    };

    enableIscsi = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable pure-Rust RFC 7143 iSCSI block target on TCP/3260 with mandatory local NVMe WAL.";
    };

    enableSmb = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable hardened native Samba SMB 3.1.1 server + FUSE3 sync controller.";
    };

    enableCaddy = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Automatically configure Caddy reverse proxy with Let's Encrypt HTTPS for `services.planefs.domain`.";
    };

    enableLocalBotApi = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Enable a local Telegram Bot API Server (--local) bound strictly to 127.0.0.1 using pkgs.telegram-bot-api.
        Unlocks 64–512 MiB chunks (up to 2,000 MiB) and reads downloaded files directly from disk with zero HTTP overhead.
        Requires TELEGRAM_API_ID and TELEGRAM_API_HASH in `services.planefs.environmentFile` (from https://my.telegram.org).
      '';
    };

    localBotApiPort = lib.mkOption {
      type = lib.types.port;
      default = 8081;
      description = "Loopback HTTP port for the local Telegram Bot API Server.";
    };

    localBotApiStatPort = lib.mkOption {
      type = lib.types.port;
      default = 8082;
      description = "Loopback statistics HTTP port for the local Telegram Bot API Server.";
    };

    localBotApiChunkBytes = lib.mkOption {
      type = lib.types.int;
      default = 67108864; # 64 MiB balanced recommendation
      description = "Default chunk size in bytes when enableLocalBotApi is true (default 64 MiB; up to 512 MiB).";
    };

    localBotApiPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.telegram-bot-api;
      description = "Package providing the native telegram-bot-api binary.";
    };

    bunPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.bun;
      description = "Bun package used to run PlaneFS core.";
    };

    engineBin = lib.mkOption {
      type = lib.types.str;
      default = "/usr/local/bin/planefs-engine";
      description = "Path to compiled planefs-engine binary.";
    };

    gatewayBin = lib.mkOption {
      type = lib.types.str;
      default = "/usr/local/bin/planefs-gateway";
      description = "Path to compiled planefs-gateway binary.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups.planefs = { };
    users.users.planefs = {
      isSystemUser = true;
      group = "planefs";
      home = cfg.dataDir;
      createHome = true;
    };

    systemd.tmpfiles.rules = [
      "d ${cfg.dataDir} 0750 planefs planefs -"
      "d ${cfg.dataDir}/data 0750 planefs planefs -"
      "d ${cfg.dataDir}/cache 0750 planefs planefs -"
      "d ${cfg.dataDir}/wal 0750 planefs planefs -"
      "d ${cfg.dataDir}/tls 0750 planefs planefs -"
    ] ++ lib.optionals cfg.enableLocalBotApi [
      "d ${cfg.dataDir}/telegram-bot-api 0750 planefs planefs -"
      "d ${cfg.dataDir}/telegram-bot-api/tmp 0750 planefs planefs -"
    ] ++ lib.optionals enableSmb [
      "d /srv/planefs 0755 root root -"
      "d /var/cache/planefs-smb 0750 root root -"
    ];

    programs.fuse.userAllowOther = lib.mkIf enableSmb true;

    # 0. Optional Native Local Telegram Bot API Server (--local, 127.0.0.1 only)
    systemd.services.planefs-local-bot-api = lib.mkIf cfg.enableLocalBotApi {
      description = "PlaneFS Local Telegram Bot API Server (--local)";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      before = [ "planefs.service" ] ++ lib.optionals enableEngine [ "planefs-engine.service" ];
      wants = [ "network-online.target" ];

      serviceConfig = {
        Type = "simple";
        User = "planefs";
        Group = "planefs";
        WorkingDirectory = "${cfg.dataDir}/telegram-bot-api";
        EnvironmentFile = cfg.environmentFile;
        ExecStart = "${cfg.localBotApiPackage}/bin/telegram-bot-api --local --http-ip-address=127.0.0.1 --http-port=${toString cfg.localBotApiPort} --http-stat-ip-address=127.0.0.1 --http-stat-port=${toString cfg.localBotApiStatPort} --dir=${cfg.dataDir}/telegram-bot-api --temp-dir=${cfg.dataDir}/telegram-bot-api/tmp --verbosity=1";
        Restart = "on-failure";
        RestartSec = "3s";
        LimitNOFILE = 65536;
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadWritePaths = [ "${cfg.dataDir}/telegram-bot-api" ];
      };
    };

    systemd.services.planefs-local-bot-api-gc = lib.mkIf cfg.enableLocalBotApi {
      description = "PlaneFS Local Telegram Bot API Cache Pruner (> 15m)";
      serviceConfig = {
        Type = "oneshot";
        User = "planefs";
        Group = "planefs";
        ExecStart = "${pkgs.bash}/bin/bash -c '${pkgs.findutils}/bin/find ${cfg.dataDir}/telegram-bot-api -mindepth 3 -type f -mmin +15 -delete || true; test -d ${cfg.dataDir}/telegram-bot-api/tmp && ${pkgs.findutils}/bin/find ${cfg.dataDir}/telegram-bot-api/tmp -type f -mmin +15 -delete || true'";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadWritePaths = [ "${cfg.dataDir}/telegram-bot-api" ];
      };
    };

    systemd.timers.planefs-local-bot-api-gc = lib.mkIf cfg.enableLocalBotApi {
      description = "Periodic PlaneFS Local Telegram Bot API Cache Pruner (every 10m)";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = "*:0/10";
        RandomizedDelaySec = "1m";
        Persistent = true;
      };
    };

    # 1. Core PlaneFS Control Plane + S3 + WebDAV + Media Streaming + MCP + Console UI
    systemd.services.planefs = {
      description = "PlaneFS Core Server (S3, WebDAV, Streaming, MCP & Console)";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ]
        ++ lib.optionals enableEngine [ "planefs-engine.service" ]
        ++ lib.optionals cfg.enableLocalBotApi [ "planefs-local-bot-api.service" ];
      wants = [ "network-online.target" ];

      environment = {
        NODE_ENV = "production";
        PLANEFS_DEPLOYMENT_PROFILE = "systemd";
        HOST = cfg.host;
        PORT = toString cfg.port;
        SQLITE_PATH = "${cfg.dataDir}/data/planefs.db";
        LOCAL_CACHE_DIR = "${cfg.dataDir}/cache";
        PLANEFS_WEB_DIST = resolvedWebDist;
        PLANEFS_PASSWORD_ALGO = "pbkdf2";
      } // lib.optionalAttrs (cfg.domain != null) {
        BETTER_AUTH_URL = "https://${cfg.domain}";
        S3_BASE_DOMAINS = cfg.domain;
      } // lib.optionalAttrs enableEngine {
        PLANEFS_ENGINE_URL = "http://127.0.0.1:8080";
      } // lib.optionalAttrs cfg.enableLocalBotApi {
        TELEGRAM_API_BASE = "http://127.0.0.1:${toString cfg.localBotApiPort}";
        PLANEFS_MAX_CHUNK_BYTES = toString cfg.localBotApiChunkBytes;
        TELEGRAM_LOCAL_FILES_DIR = "${cfg.dataDir}/telegram-bot-api";
      };

      serviceConfig = {
        Type = "simple";
        User = "planefs";
        Group = "planefs";
        WorkingDirectory = if usePrebuiltServer then cfg.dataDir else cfg.sourceDir;
        EnvironmentFile = cfg.environmentFile;
        ExecStart =
          if usePrebuiltServer
          then cfg.serverBin
          else "${cfg.bunPackage}/bin/bun run ${cfg.sourceDir}/apps/server/src/index.ts";
        Restart = "on-failure";
        RestartSec = "3s";
        LimitNOFILE = 65536;
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        ReadWritePaths = [ cfg.dataDir ];
      };
    };

    # 2. Optional Rust planefs-engine
    systemd.services.planefs-engine = lib.mkIf enableEngine {
      description = "PlaneFS Rust Storage Processor";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ] ++ lib.optionals cfg.enableLocalBotApi [ "planefs-local-bot-api.service" ];
      path = [ pkgs.ffmpeg-headless ];

      environment = {
        PLANEFS_ENGINE_HOST = "127.0.0.1";
        PLANEFS_ENGINE_PORT = "8080";
        PLANEFS_JWKS_URL = "http://127.0.0.1:${toString cfg.port}/_planefs/api/auth/jwks";
      } // lib.optionalAttrs cfg.enableLocalBotApi {
        TELEGRAM_API_BASE = "http://127.0.0.1:${toString cfg.localBotApiPort}";
        PLANEFS_MAX_CHUNK_BYTES = toString cfg.localBotApiChunkBytes;
        TELEGRAM_LOCAL_FILES_DIR = "${cfg.dataDir}/telegram-bot-api";
      };

      serviceConfig = {
        Type = "simple";
        User = "planefs";
        Group = "planefs";
        EnvironmentFile = cfg.environmentFile;
        ExecStart = cfg.engineBin;
        Restart = "on-failure";
        RestartSec = "3s";
        LimitNOFILE = 65536;
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadWritePaths = [ cfg.dataDir ];
      };
    };

    # 3. Optional Rust Multi-Protocol Gateway (NFSv3+TLS & iSCSI Block Target)
    systemd.services.planefs-gateway = lib.mkIf enableGateway {
      description = "PlaneFS Rust Protocol Gateway (NFSv3+TLS & iSCSI)";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" "planefs.service" ];
      wants = [ "planefs.service" ];

      environment = {
        PLANEFS_API_URL = "http://127.0.0.1:${toString cfg.port}";
        PLANEFS_URL = "http://127.0.0.1:${toString cfg.port}";
        PLANEFS_SYNC_BUNDLE = "true";
        PLANEFS_GATEWAY_HOST = cfg.gatewayBindIp;
        PLANEFS_GATEWAY_HEALTH_PORT = "8090";
        PLANEFS_ENABLE_NFS = lib.boolToString enableNfs;
        PLANEFS_ENABLE_ISCSI = lib.boolToString enableIscsi;
        PLANEFS_ISCSI_WAL_DIR = "${cfg.dataDir}/wal";
        PLANEFS_GATEWAY_CACHE_DIR = "${cfg.dataDir}/cache/gateway";
        PLANEFS_CACHE_DIR = "${cfg.dataDir}/cache/gateway";
      };

      serviceConfig = {
        Type = "simple";
        User = "planefs";
        Group = "planefs";
        EnvironmentFile = cfg.environmentFile;
        ExecStart = cfg.gatewayBin;
        Restart = "on-failure";
        RestartSec = "5s";
        TimeoutStopSec = "45s";
        LimitNOFILE = 65536;
        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadWritePaths = [ cfg.dataDir ];
      };
    };

    # 4. Optional Native Samba SMB 3.1.1 + FUSE3 Sync Controller
    services.samba = lib.mkIf enableSmb {
      enable = true;
      nmbd.enable = false;
      winbindd.enable = false;
      settings = {
        global = {
          "server min protocol" = "SMB3_00";
          "server signing" = "mandatory";
          "smb encrypt" = "required";
          "ntlm auth" = "ntlmv2-only";
          "restrict anonymous" = "2";
          "map to guest" = "never";
          "disable netbios" = "yes";
          # Explicit IP/CIDR binding works cleanly on WireGuard/Tailscale POINTOPOINT interfaces
          "interfaces" =
            if cfg.gatewayBindIp == "127.0.0.1" then "127.0.0.1/8"
            else "${if lib.hasInfix "/" cfg.gatewayBindIp then cfg.gatewayBindIp else "${cfg.gatewayBindIp}/32"} 127.0.0.1/8";
          "bind interfaces only" = "yes";
          "use sendfile" = "no";
          "strict sync" = "no";
          "dos filetimes" = "yes";
          "dos filemode" = "yes";
          "ea support" = "yes";
          "store dos attributes" = "yes";
          "vfs objects" = "catia fruit streams_xattr";
          "fruit:aapl" = "yes";
          "fruit:metadata" = "stream";
          "fruit:resource" = "file";
          "fruit:nfs_aces" = "no";
          "fruit:wipe_intentionally_left_blank_rfork" = "yes";
          "fruit:delete_empty_adfiles" = "yes";
          "include" = "/etc/samba/shares.conf";
        };
      };
    };

    systemd.services.planefs-smb-sync = lib.mkIf enableSmb {
      description = "PlaneFS SMB 3.1.1 Credential & FUSE3 Mount Sync Controller";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" "planefs.service" "samba-smbd.service" ];
      path = [ pkgs.python3 pkgs.samba pkgs.fuse3 pkgs.shadow ];

      environment = {
        PLANEFS_API_URL = "http://127.0.0.1:${toString cfg.port}";
      };

      serviceConfig = {
        Type = "simple";
        EnvironmentFile = cfg.environmentFile;
        ExecStart = "${pkgs.python3}/bin/python3 ${resolvedSmbSync}";
        Restart = "on-failure";
        RestartSec = "5s";
        TimeoutStopSec = "60s";
        OOMPolicy = "continue";
      };
    };

    # 5. Optional Caddy Automatic HTTPS Reverse Proxy (Zero Buffering Streaming)
    services.caddy = lib.mkIf (cfg.enableCaddy && cfg.domain != null) {
      enable = true;
      virtualHosts."${cfg.domain}".extraConfig = ''
        reverse_proxy http://127.0.0.1:${toString cfg.port} {
          flush_interval -1
          header_up Host {host}
          header_up X-Forwarded-Proto {scheme}
        }
      '';
    };
  };
}
