import { FileSizeChecker } from "../scanner.types";

export const checkFileSize: FileSizeChecker = (buffer, config) => {
  //   const config: ScannerConfig = {
  //   maxSizeBytes: 5 * 1024 * 1024
  // }
  const fileMB = (buffer.length / 1024 / 1024).toFixed(2);
  const maxMB = (config.maxSizeBytes / 1024 / 1024).toFixed(2);
  if (buffer.length > config.maxSizeBytes) {
    return {
      safe: false,
      reason: "File exceeds maximum allowed size",
      details: [`File is ${fileMB}MB, max allowed is ${maxMB}MB`],
    };
  }

  return {
    safe: true,
    details: [`File size ${buffer.length} bytes is within limit`],
  };
};
