import { checkExtension } from "../src/checkers/extension";
import { ScannerConfig } from "../src/types";

describe("checkExtension", () => {
  const config: ScannerConfig = {
    maxSizeBytes: 5 * 1024 * 1024,
    blockedExtensions: ["exe", "bat", "sh"],
    blockedPatterns: [],
  };

  it("should return safe:false for blocked extension", () => {
    const result = checkExtension("virus.exe", config);
    expect(result.safe).toBe(false);
  });

  it("should return safe:true for allowed extension", () => {
    const result = checkExtension("photo.png", config);
    expect(result.safe).toBe(true);
  });

  it("should return safe:true for no extension", () => {
    const result = checkExtension("noextension", config);
    expect(result.safe).toBe(true);
  });
});
