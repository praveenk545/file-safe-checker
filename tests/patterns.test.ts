import { checkPatterns } from "../src/checkers/patterns";
import { ScannerConfig } from "../src/types";

describe("checkPatterns", () => {
  const config: ScannerConfig = {
    maxSizeBytes: 5 * 1024 * 1024,
    blockedExtensions: [],
    blockedPatterns: ["eval(", "<script", "powershell"],
  };

  it("should return safe:false for script tag", () => {
    const buffer = Buffer.from('<script>alert("xss")</script>');
    const result = checkPatterns(buffer, config);
    expect(result.safe).toBe(false);
  });

  it("should return safe:false for eval pattern", () => {
    const buffer = Buffer.from('eval(atob("somecode"))');
    const result = checkPatterns(buffer, config);
    expect(result.safe).toBe(false);
  });

  it("should return safe:true for clean content", () => {
    const buffer = Buffer.from("hello this is a normal document");
    const result = checkPatterns(buffer, config);
    expect(result.safe).toBe(true);
  });
});
