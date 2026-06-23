import * as crypto from "crypto";
import { ScannerStore } from "./scanner.types";
import { ScanReport, ScanResult } from "./types";
import { checkFileSize } from "./checkers/fileSize";
import { checkExtension } from "./checkers/extension";
import { checkMagicBytes } from "./checkers/magicBytes";
import { checkPatterns } from "./checkers/patterns";

function buildReport(data: {
  safe: boolean;
  blockedReason?: string;
  checks: ScanReport["checks"];
  buffer: Buffer;
  filename: string;
  mimeType: string;
  startTime: number;
}): ScanReport {
  return {
    safe: data.safe,
    blockedReason: data.blockedReason,
    status: data.safe ? "clean" : "blocked",
    file: {
      name: data.filename,
      type: "unknown",
      dangerous: !data.safe,
      mimeType: data.mimeType,
      sizeBytes: data.buffer.length,
      sha256: crypto.createHash("sha256").update(data.buffer).digest("hex"),
      uploadedAt: new Date(),
    },
    checks: data.checks,
    scannedAt: new Date(),
    durationMs: Date.now() - data.startTime,
    findings: [
      ...data.checks.fileSize.details,
      ...data.checks.extension.details,
      ...data.checks.magicBytes.details,
      ...data.checks.patterns.details,
    ],
  };
}

export const FileSafeChecker: ScannerStore = {
  checkFileSize,
  checkExtension,
  checkMagicBytes,
  checkPatterns,

  async scan(input, config) {
    const emptyResult: ScanResult = { safe: true, details: [] };
    const startTime = Date.now();
    const { buffer, filename = "unknown", mimeType = "unknown" } = input;

    // step 1 — size check
    const sizeResult = checkFileSize(buffer, config);
    if (!sizeResult.safe) {
      return buildReport({
        safe: false,
        blockedReason: sizeResult.reason,
        checks: {
          fileSize: sizeResult,
          extension: emptyResult,
          magicBytes: emptyResult,
          patterns: emptyResult,
        },
        buffer,
        filename,
        mimeType,
        startTime,
      });
    }

    // step 2 — extension check
    const extResult = checkExtension(filename, config);
    if (!extResult.safe) {
      return buildReport({
        safe: false,
        blockedReason: extResult.reason,
        checks: {
          fileSize: sizeResult,
          extension: extResult,
          magicBytes: emptyResult,
          patterns: emptyResult,
        },
        buffer,
        filename,
        mimeType,
        startTime,
      });
    }

    const magicResult = checkMagicBytes(buffer, config);
    if (!magicResult.safe) {
      return buildReport({
        safe: false,
        blockedReason: magicResult.reason,
        checks: {
          fileSize: sizeResult,
          extension: extResult,
          magicBytes: magicResult,
          patterns: emptyResult,
        },
        buffer,
        filename,
        mimeType,
        startTime,
      });
    }

    const patternResult = checkPatterns(buffer, config);
    if (!patternResult.safe) {
      return buildReport({
        safe: false,
        blockedReason: patternResult.reason,
        checks: {
          fileSize: sizeResult,
          extension: extResult,
          magicBytes: magicResult,
          patterns: patternResult,
        },
        buffer,
        filename,
        mimeType,
        startTime,
      });
    }
    return buildReport({
      safe: true,
      checks: {
        fileSize: sizeResult,
        extension: extResult,
        magicBytes: magicResult,
        patterns: patternResult,
      },
      buffer,
      filename,
      mimeType,
      startTime,
    });
  },
};
