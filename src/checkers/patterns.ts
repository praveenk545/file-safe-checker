import { PatternChecker } from "../scanner.types";

export const checkPatterns: PatternChecker = (buffer, config) => {
  const content = buffer.toString("utf8");
  const found = config.blockedPatterns.find((p) => content.includes(p));
  if (found) {
    return {
      safe: false,
      reason: "Suspicious pattern detected",
      details: [`Found pattern: ${found}`],
    };
  }
  return {
    safe: true,
    details: ["No suspicious patterns found"],
  };
};
