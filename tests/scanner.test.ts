import { FileSafeChecker } from "../src/index";
import { ScannerConfig, ScanInput } from "../src/types";

describe("FileSafeChecker", () => {
  const config: ScannerConfig = {
    maxSizeBytes: 5 * 1024 * 1024,
    blockedExtensions: ["exe", "bat", "sh"],
    blockedPatterns: ["eval(", "<script", "powershell"],
    blockedFileTypes: ["exe", "elf"],
  };

  it("should block oversized file", async () => {
    const input: ScanInput = {
      buffer: Buffer.alloc(6 * 1024 * 1024),
      filename: "large.pdf",
      mimeType: "application/pdf",
    };
    const result = await FileSafeChecker.scan(input, config);
    expect(result.safe).toBe(false);
    expect(result.status).toBe("blocked");
  });

  it("should block dangerous extension", async () => {
    const input: ScanInput = {
      buffer: Buffer.alloc(1024),
      filename: "virus.exe",
      mimeType: "application/octet-stream",
    };
    const result = await FileSafeChecker.scan(input, config);
    expect(result.safe).toBe(false);
    expect(result.status).toBe("blocked");
  });

  it("should block dangerous magic bytes", async () => {
    const input: ScanInput = {
      buffer: Buffer.from("4D5A9000", "hex"),
      filename: "fake.png",
      mimeType: "image/png",
    };
    const result = await FileSafeChecker.scan(input, config);
    expect(result.safe).toBe(false);
  });

  it("should block suspicious patterns", async () => {
    const input: ScanInput = {
      buffer: Buffer.from('<script>alert("xss")</script>'),
      filename: "malicious.html",
      mimeType: "text/html",
    };
    const result = await FileSafeChecker.scan(input, config);
    expect(result.safe).toBe(false);
  });

  it("should pass clean file", async () => {
    const input: ScanInput = {
      buffer: Buffer.alloc(1 * 1024 * 1024),
      filename: "clean.txt",
      mimeType: "text/plain",
    };
    const result = await FileSafeChecker.scan(input, config);
    expect(result.safe).toBe(true);
    expect(result.status).toBe("clean");
    expect(result.file.sha256).toBeDefined();
    expect(result.durationMs).toBeGreaterThanOrEqual(0);
  });
});
