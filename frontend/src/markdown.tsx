import { useState, type ReactNode } from "react";

// Renders the subset of Markdown that the workbench report generator writes:
// headings, horizontal rules, block quotes, pipe tables, fenced code blocks and
// paragraphs carrying **bold** and `code`. Everything is built from React
// elements; markup inside the text is never interpreted as HTML.

const FENCE = /^```/;
const CODE_LIMIT = 40;

function inline(text: string, prefix: string): ReactNode[] {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, i) => {
    const key = `${prefix}${i}`;
    if (/^\*\*[^*]+\*\*$/.test(part))
      return <strong key={key}>{part.slice(2, -2)}</strong>;
    if (/^`[^`]+`$/.test(part))
      return <code key={key}>{part.slice(1, -1)}</code>;
    return part;
  });
}

function CodeBlock({ lines }: { lines: string[] }) {
  const [open, setOpen] = useState(false);
  const clipped = !open && lines.length > CODE_LIMIT;
  return (
    <div className="md-code">
      <pre>
        <code>{(clipped ? lines.slice(0, CODE_LIMIT) : lines).join("\n")}</code>
      </pre>
      {lines.length > CODE_LIMIT && (
        <button className="text-action" onClick={() => setOpen(!open)}>
          {open ? "收起" : `展开全部 ${lines.length} 行`}
        </button>
      )}
    </div>
  );
}

const cells = (line: string) => {
  const trimmed = line.trim();
  const inner = trimmed.startsWith("|") ? trimmed.slice(1) : trimmed;
  return (inner.endsWith("|") ? inner.slice(0, -1) : inner)
    .split("|")
    .map((c) => c.trim());
};

export function Markdown({ text }: { text: string }) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const out: ReactNode[] = [];
  const paragraph: string[] = [];
  let i = 0,
    key = 0;
  const flush = () => {
    if (!paragraph.length) return;
    const body = paragraph.splice(0);
    out.push(
      <p key={key++}>
        {body.map((l, n) => (
          <span key={n}>
            {inline(l, `${n}-`)}
            {n < body.length - 1 && <br />}
          </span>
        ))}
      </p>,
    );
  };
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      flush();
      i++;
    } else if (FENCE.test(line.trim())) {
      flush();
      const body: string[] = [];
      i++;
      while (i < lines.length && !FENCE.test(lines[i].trim())) {
        body.push(lines[i]);
        i++;
      }
      i++;
      out.push(<CodeBlock key={key++} lines={body} />);
    } else if (/^(#{1,6})\s+(.*)$/.test(line)) {
      flush();
      const m = /^(#{1,6})\s+(.*)$/.exec(line)!;
      // the page already owns an <h1>; report headings start one level down
      const Tag = `h${Math.min(m[1].length + 1, 5)}` as "h2";
      out.push(<Tag key={key++}>{inline(m[2], "h")}</Tag>);
      i++;
    } else if (/^\s*-{3,}\s*$/.test(line)) {
      flush();
      out.push(<hr key={key++} />);
      i++;
    } else if (/^\s*>/.test(line)) {
      flush();
      const body: string[] = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) {
        body.push(lines[i].replace(/^\s*>\s?/, ""));
        i++;
      }
      out.push(
        <blockquote key={key++}>
          {body
            .filter((b) => b.trim())
            .map((b, n) => (
              <p key={n}>{inline(b, `${n}-`)}</p>
            ))}
        </blockquote>,
      );
    } else if (
      line.includes("|") &&
      i + 1 < lines.length &&
      lines[i + 1].includes("|") &&
      /^\s*\|?\s*:?-{3,}/.test(lines[i + 1])
    ) {
      flush();
      const head = cells(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].includes("|") && lines[i].trim()) {
        rows.push(cells(lines[i]));
        i++;
      }
      out.push(
        <table key={key++}>
          <thead>
            <tr>
              {head.map((c, n) => (
                <th key={n}>{inline(c, `${n}-`)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((r, n) => (
              <tr key={n}>
                {head.map((_, c) => (
                  <td key={c}>{inline(r[c] ?? "", `${n}-${c}-`)}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>,
      );
    } else {
      paragraph.push(line);
      i++;
    }
  }
  flush();
  return <div className="md">{out}</div>;
}
