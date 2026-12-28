import type { IscsiLunDTO, NfsExportDTO } from "@planefs/contracts";

export type FuseCacheMode = "full" | "writes" | "off";

export function extractGatewayHost(endpoint: string): string {
  const cleaned = endpoint.trim();
  if (!cleaned) return "planefs.local";
  try {
    return new URL(cleaned).hostname || "planefs.local";
  } catch {
    return cleaned.replace(/^https?:\/\//, "").split(/[/:]/)[0] || "planefs.local";
  }
}

export function buildFuseSnippets(params: {
  endpoint: string;
  bucket: string;
  cacheMode: FuseCacheMode;
  readOnly: boolean;
}) {
  const endpoint = params.endpoint.replace(/\/$/, "");
  const bucket = params.bucket || "my-bucket";
  const roFlag = params.readOnly ? " --read-only" : "";

  return {
    linux: {
      title: "Linux — FUSE3 + FUSE_PASSTHROUGH",
      language: "bash",
      code: [
        `# 1. Authenticate once via Better Auth Device Flow (zero static secrets on disk)`,
        `planefs login --url ${endpoint}`,
        ``,
        `# 2. Mount bucket with native kernel FUSE3 + FUSE_PASSTHROUGH`,
        `mkdir -p /mnt/planefs`,
        `planefs mount ${bucket} /mnt/planefs --backend fuse --cache-mode ${params.cacheMode}${roFlag}`,
      ].join("\n"),
    },
    macos: {
      title: "macOS Apple Silicon — Zero-Kext Localhost NFSv3",
      language: "bash",
      code: [
        `# 1. Authenticate once via Better Auth Device Flow`,
        `planefs login --url ${endpoint}`,
        ``,
        `# 2. Mount with zero kernel extensions (native macOS loopback NFSv3 bridge)`,
        `mkdir -p ~/PlaneFS`,
        `planefs mount ${bucket} ~/PlaneFS --backend nfs-loopback --cache-mode ${params.cacheMode}${roFlag}`,
      ].join("\n"),
    },
    windows: {
      title: "Windows — WinFsp Native Drive Mount",
      language: "powershell",
      code: [
        `# Requires WinFsp (winget install WinFsp.WinFsp)`,
        `planefs-mount --url ${endpoint} --bucket ${bucket} --mountpoint Z: --cache-mode ${params.cacheMode}${roFlag}`,
      ].join("\n"),
    },
  };
}

export function buildNfsSnippets(params: {
  host: string;
  exportItem?: Pick<NfsExportDTO, "name" | "exportPath" | "requireTls" | "readOnly" | "portmapCompat"> | null;
}) {
  const host = params.host || "planefs.local";
  const exportPath = params.exportItem?.exportPath || "/exports/media";
  const exportName = (params.exportItem?.name || "planefs-nfs")
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-|-$/g, "") || "planefs-nfs";
  const requireTls = params.exportItem?.requireTls ?? true;
  const roOpt = params.exportItem?.readOnly ? ",ro" : "";
  const tlsOpt = requireTls ? ",xprtsec=mtls" : "";
  const mountOpts = `vers=3,tcp,port=2049,mountport=2049,nolock${tlsOpt}${roOpt}`;

  return {
    linux: {
      title: requireTls
        ? "Linux — NFSv3 over RFC 9289 TLS 1.3 (ktls / tlshd)"
        : "Linux — NFSv3 over TCP/2049",
      language: "bash",
      code: [
        requireTls
          ? `# Requires Linux 6.5+ with ktls-utils (tlshd) and client certificate pinned in mTLS list`
          : `# Plain TCP NFSv3 mount (enable TLS 1.3 + mTLS for production networks)`,
        `sudo mkdir -p /mnt/planefs-nfs`,
        `sudo mount -t nfs -o ${mountOpts} ${host}:${exportPath} /mnt/planefs-nfs`,
      ].join("\n"),
    },
    macos: {
      title: "macOS — Native NFSv3 Client",
      language: "bash",
      code: [
        `mkdir -p ~/PlaneFS-NFS`,
        `sudo mount_nfs -o vers=3,tcp,port=2049,mountport=2049,nolocks,noresvport${roOpt} \\`,
        `  ${host}:${exportPath} ~/PlaneFS-NFS`,
      ].join("\n"),
    },
    proxmox: {
      title: "Proxmox VE — Storage Pool Attachment",
      language: "bash",
      code: [
        `pvesm add nfs ${exportName} \\`,
        `  --server ${host} \\`,
        `  --export ${exportPath} \\`,
        `  --content backup,iso,vztmpl \\`,
        `  --options ${mountOpts}`,
      ].join("\n"),
    },
    kubernetes: {
      title: "Kubernetes — PersistentVolume YAML",
      language: "yaml",
      code: [
        `apiVersion: v1`,
        `kind: PersistentVolume`,
        `metadata:`,
        `  name: planefs-${exportName}`,
        `spec:`,
        `  capacity:`,
        `    storage: 1Ti`,
        `  accessModes:`,
        params.exportItem?.readOnly ? `    - ReadOnlyMany` : `    - ReadWriteMany`,
        `  persistentVolumeReclaimPolicy: Retain`,
        `  mountOptions:`,
        `    - vers=3`,
        `    - tcp`,
        `    - port=2049`,
        `    - mountport=2049`,
        `    - nolock`,
        ...(requireTls ? [`    - xprtsec=mtls`] : []),
        ...(params.exportItem?.readOnly ? [`    - ro`] : []),
        `  nfs:`,
        `    server: ${host}`,
        `    path: ${exportPath}`,
      ].join("\n"),
    },
  };
}

export function buildSmbSnippets(params: {
  host: string;
  share: string;
  username: string;
}) {
  const host = params.host || "planefs.local";
  const share = params.share || "my-bucket";
  const username = params.username || "pfs_smb_username";

  return {
    windows: {
      title: "Windows 11 24H2 — SMB 3.1.1 (TCP/445 & Alternate /TCPPORT:1445)",
      language: "powershell",
      code: [
        `# Standard SMB 3.1.1 encrypted share on TCP/445`,
        `net use Z: \\\\${host}\\${share} /user:${username} * /persistent:yes`,
        ``,
        `# Windows 11 24H2+ alternate TCP port (bypasses residential ISP TCP/445 blocks)`,
        `net use Z: \\\\${host}\\${share} /user:${username} * /TCPPORT:1445`,
      ].join("\n"),
    },
    macosIos: {
      title: "macOS Finder & iOS Files App",
      language: "bash",
      code: [
        `# Finder (Cmd+K -> Connect to Server) or iOS/iPadOS Files App:`,
        `smb://${host}/${share}`,
        `# Username: ${username}`,
        ``,
        `# macOS Terminal mount:`,
        `mkdir -p ~/PlaneFS-SMB`,
        `mount_smbfs "//${username}@${host}/${share}" ~/PlaneFS-SMB`,
      ].join("\n"),
    },
    linux: {
      title: "Linux — CIFS / SMB 3.1.1 with Mandatory Encryption (seal)",
      language: "bash",
      code: [
        `sudo mkdir -p /mnt/planefs-smb`,
        `sudo mount -t cifs //${host}/${share} /mnt/planefs-smb \\`,
        `  -o username=${username},vers=3.1.1,seal,uid=$(id -u),gid=$(id -g)`,
      ].join("\n"),
    },
    docker: {
      title: "Self-Hosted Docker — Start planefs-smb Gateway Sidecar",
      language: "bash",
      code: [
        `# Syncs pfk2-wrapped NT hashes from the control plane & listens on TCP/445 (and optional 1445)`,
        `docker compose --profile smb up -d planefs-smb`,
      ].join("\n"),
    },
  };
}

export function buildIscsiSnippets(params: {
  host: string;
  lun: Pick<IscsiLunDTO, "name" | "iqn" | "lunNumber" | "readOnly">;
  chapUsername?: string;
}) {
  const host = params.host || "planefs.local";
  const iqn = params.lun.iqn;
  const user = params.chapUsername || "pfs_chap_username";
  const storageId = params.lun.name
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-|-$/g, "") || "planefs-lun";

  return {
    linux: {
      title: "Linux — open-iscsi Discovery, Mutual CHAP & Login",
      language: "bash",
      code: [
        `# 1. Discover targets on TCP/3260`,
        `sudo iscsiadm -m discovery -t sendtargets -p ${host}:3260`,
        ``,
        `# 2. Configure Mutual CHAP credentials for this LUN`,
        `sudo iscsiadm -m node -T ${iqn} -p ${host}:3260 -o update -n node.session.auth.authmethod -v CHAP`,
        `sudo iscsiadm -m node -T ${iqn} -p ${host}:3260 -o update -n node.session.auth.username -v ${user}`,
        `sudo iscsiadm -m node -T ${iqn} -p ${host}:3260 -o update -n node.session.auth.password -v '<TARGET_SECRET>'`,
        `sudo iscsiadm -m node -T ${iqn} -p ${host}:3260 -o update -n node.session.auth.username_in -v ${user}`,
        `sudo iscsiadm -m node -T ${iqn} -p ${host}:3260 -o update -n node.session.auth.password_in -v '<INITIATOR_SECRET>'`,
        ``,
        `# 3. Login (acquires exclusive single-writer lease if RW)`,
        `sudo iscsiadm -m node -T ${iqn} -p ${host}:3260 --login`,
      ].join("\n"),
    },
    windows: {
      title: "Windows — Native iSCSI Initiator (PowerShell)",
      language: "powershell",
      code: [
        `New-IscsiTargetPortal -TargetPortalAddress ${host} -TargetPortalPortNumber 3260`,
        `Connect-IscsiTarget \`\n  -NodeAddress "${iqn}" \`\n  -TargetPortalAddress ${host} \`\n  -TargetPortalPortNumber 3260 \`\n  -AuthenticationType MUTUALCHAP \`\n  -ChapUsername "${user}" \`\n  -ChapSecret "<TARGET_SECRET>" \`\n  -IsPersistent $true`,
      ].join("\n"),
    },
    proxmox: {
      title: "Proxmox VE — iSCSI Target Attachment",
      language: "bash",
      code: [
        `pvesm add iscsi ${storageId} \\`,
        `  --portal ${host}:3260 \\`,
        `  --target ${iqn} \\`,
        `  --content images`,
      ].join("\n"),
    },
    docker: {
      title: "Self-Hosted Docker — Start iSCSI Target with Local NVMe WAL",
      language: "bash",
      code: [
        `# Mount a persistent local NVMe/SSD directory at /var/lib/planefs/wal for RW LUNs`,
        `docker compose --profile iscsi up -d planefs-gateway`,
      ].join("\n"),
    },
  };
}
