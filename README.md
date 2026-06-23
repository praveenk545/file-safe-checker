# file-safe-checker

A TypeScript file scanner that blocks dangerous uploads by checking:

- File size limits
- Dangerous extensions (.exe, .bat, .sh)
- Magic bytes (detects fake file types)
- Suspicious patterns (eval, <script, powershell)

## Install

```bash
npm install file-safe-checker
```

## Usage

```typescript
import { FileSafeChecker } from "file-safe-checker";

const result = await FileSafeChecker.scan(
  {
    buffer: fileBuffer,
    filename: "upload.png",
    mimeType: "image/png",
    uploadedAt: new Date(),
  },
  {
    maxSizeBytes: 5 * 1024 * 1024,
    blockedExtensions: ["exe", "bat", "sh", "ps1"],
    blockedPatterns: ["eval(", "<script", "powershell"],
    blockedFileTypes: ["exe", "elf"],
  },
);

if (!result.safe) {
  console.log("Blocked:", result.blockedReason);
} else {
  console.log("Clean file:", result.file.sha256);
}
```

## ScanReport

```typescript
{
  safe:           boolean
  status:         'clean' | 'blocked' | 'suspicious'
  blockedReason?: string
  file: {
    name:       string
    type:       string
    sizeBytes:  number
    sha256:     string
    uploadedAt: Date
  }
  durationMs: number
  findings:   string[]
}
```

## License

MIT
