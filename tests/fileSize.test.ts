import { checkFileSize } from "../src/checkers/fileSize";
import { ScannerConfig } from "../src/types"; // ← add this

describe("checkFileSize", () => {
  const config: ScannerConfig = {
    maxSizeBytes: 5 * 1024 * 1024,
    blockedExtensions: [],
    blockedPatterns: [],
  };

  it("should return safe:false when file is too large", () => {
    const buffer = Buffer.alloc(config.maxSizeBytes + 1);
    const result = checkFileSize(buffer, config);
    expect(result.safe).toBe(false);
    expect(result.reason).toBe("File exceeds maximum allowed size");
  });

  it("should return safe:true when file is within limit", () => {
    const buffer = Buffer.alloc(1 * 1024 * 1024);
    const result = checkFileSize(buffer, config);
    expect(result.safe).toBe(true);
  });

  it("should return safe:true when file is exactly at limit", () => {
    const buffer = Buffer.alloc(config.maxSizeBytes);
    const result = checkFileSize(buffer, config);
    expect(result.safe).toBe(true);
  });
});
