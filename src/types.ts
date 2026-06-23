export type DangerousFileType =
  | "exe"
  | "elf"
  | "msi"
  | "dmg"
  | "apk"
  | "sh"
  | "bat"
  | "ps1"
  | "vbs"
  | "jar";

export type SafeFileType =
  | "png"
  | "jpeg"
  | "gif"
  | "webp"
  | "pdf"
  | "docx"
  | "xlsx"
  | "mp4"
  | "mp3"
  | "txt"
  | "csv"
  | "zip"
  | "json";

export type FileType = DangerousFileType | SafeFileType | "unknown";

export type ScanStatus = "clean" | "blocked" | "suspicious";

export type MagicByteMap = Record<string, FileType>;

export type uploadedAt = Date;

export interface ScanResult {
  safe: boolean; // did this check pass?
  reason?: string; // why it failed (optional)
  details: string[]; // list of findings
}

export interface ScanReport {
  safe: boolean;
  status: ScanStatus;
  blockedReason?: string;

  file: {
    name: string;
    type: FileType; // enforced — no random strings
    dangerous: boolean; // is it a DangerousFileType?
    mimeType: string;
    sizeBytes: number;
    sha256: string;
    uploadedAt: Date;
  };

  checks: {
    fileSize: ScanResult;
    extension: ScanResult;
    magicBytes: ScanResult;
    patterns: ScanResult;
  };

  scannedAt: Date;
  durationMs: number;
  findings: string[];
}

export interface ScanInput {
  buffer: Buffer;
  filename?: string;
  uploadedAt?: Date;
  mimeType?: string;
}

export interface ScannerConfig {
  maxSizeBytes: number;
  blockedExtensions: string[];
  blockedPatterns: string[];
  scanZipContents?: boolean;
  blockedFileTypes?: FileType[];
}
