import { MagicBytesChecker } from "../scanner.types";
import { MagicByteMap, DangerousFileType } from "../types";

const signatures: MagicByteMap = {
  FFD8FF: "jpeg",
  "89504E47": "png",
  "25504446": "pdf",
  "4D5A": "exe",
  "504B0304": "zip",
  "7F454C46": "elf",
};

export const checkMagicBytes: MagicBytesChecker = (buffer, config) => {
  const hex = buffer.slice(0, 8).toString("hex").toUpperCase();
  for (const [signature, fileType] of Object.entries(signatures)) {
    if (hex.startsWith(signature)) {
      const dangerous = config.blockedFileTypes ?? ["exe", "elf", "sh", "bat"];

      if (dangerous.includes(fileType as DangerousFileType)) {
        return {
          safe: false,
          reason: `Dangerous file type detected`,
          details: [`File is ${fileType} based on magic bytes`],
        };
      }
      if (fileType === "zip") {
        return {
          safe: true,
          details: [
            "File is a ZIP archive",
            "Warning: contents not scanned — scan after extraction",
          ],
        };
      }

      return {
        safe: true,
        details: [`File identified as ${fileType}`],
      };
    }
  }

  return {
    safe: true,
    details: ["File type unknown — no magic bytes matched"],
  };
};
