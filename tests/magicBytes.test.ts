import { checkMagicBytes } from "../src/checkers/magicBytes";
import { ScannerConfig } from "../src/types";

describe("checkMagicBytes", () => {
  const config: ScannerConfig = {
    maxSizeBytes: 5 * 1024 * 1024,
    blockedExtensions: [],
    blockedPatterns: [],
    blockedFileTypes: ["exe", "elf"],
  };

  it("should return safe:false for EXE file", () => {
    const buffer = Buffer.from("4D5A90", "hex"); // EXE magic bytes
    const result = checkMagicBytes(buffer, config);
    expect(result.safe).toBe(false);
  });

  it("should return safe:true for PNG file", () => {
    const buffer = Buffer.from("89504E47", "hex"); // PNG magic bytes
    const result = checkMagicBytes(buffer, config);
    expect(result.safe).toBe(true);
  });

  it("should return safe:true for unknown file", () => {
    const buffer = Buffer.from("00000000", "hex"); // no signature match
    const result = checkMagicBytes(buffer, config);
    expect(result.safe).toBe(true);
  });
});
