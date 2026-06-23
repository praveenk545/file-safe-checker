import { ExtensionChecker } from "../scanner.types";

export const checkExtension: ExtensionChecker = (filename, config) => {
  const ext = filename.split(".").pop()?.toLowerCase();
  if (!ext || ext === filename.toLowerCase()) {
    return {
      safe: true,
      details: ["No file extension detected"],
    };
  }

  const blocked = new Set(config.blockedExtensions);

  if (blocked.has(ext)) {
    return {
      safe: false,
      reason: "Blocked file extension detected",
      details: [`Extension .${ext} is not allowed`],
    };
  }

  return {
    safe: true,
    details: [`Extension .${ext} is allowed`],
  };
};
