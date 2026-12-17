import { useState } from "react";

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard can be blocked on plain http; the text stays selectable.
    }
  }

  return (
    <button type="button" className="quiet" onClick={copy}>
      {copied ? "Copied" : label}
    </button>
  );
}
