//
import { ScanInput, ScannerConfig, ScanReport, ScanResult } from "./types";

export type FileSizeChecker = (
  buffer: Buffer,
  config: ScannerConfig,
) => ScanResult;

export type ExtensionChecker = (
  filename: string,
  config: ScannerConfig,
) => ScanResult;

export type MagicBytesChecker = (
  buffer: Buffer,
  config: ScannerConfig,
) => ScanResult;

export type PatternChecker = (
  buffer: Buffer,
  config: ScannerConfig,
) => ScanResult;

export type Scanner = (
  input: ScanInput,
  config: ScannerConfig,
) => Promise<ScanReport>;

export type ScannerStore = {
  checkFileSize: FileSizeChecker;
  checkExtension: ExtensionChecker;
  checkMagicBytes: MagicBytesChecker;
  checkPatterns: PatternChecker;
  scan: Scanner;
};
