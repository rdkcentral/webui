const fs = require("fs");
const path = require("path");
const vm = require("vm");

const STYLES = path.resolve(__dirname, "..", "..", "source", "Styles");
const VOID = new Set("area base br col embed hr img input link meta param source track wbr".split(" "));
const OPTIONAL_END = new Set("li p dt dd tr td th thead tbody tfoot option optgroup colgroup".split(" "));
const JS_TYPES = new Set(["", "text/javascript", "application/javascript", "module"]);
const CODE_BLOCK = /<\?%([^]*?)\?>/g;
const INCLUDE = /^\s*include\(\s*['"]([^'"]+)['"]\s*\)\s*;?\s*$/;

function flatten(relative, roots, seen = new Set()) {
  if (seen.has(relative)) return "";
  seen.add(relative);

  let file;
  for (const root of [...roots].reverse()) {
    const candidate = path.join(root, relative);
    if (fs.existsSync(candidate)) {
      file = candidate;
      break;
    }
  }
  if (!file) return "";

  const text = fs.readFileSync(file, "utf8");
  return text.replace(CODE_BLOCK, (_match, code) => {
    const expression = code.match(/^=([\s\S]*)$/);
    if (expression) return "0";
    const include = code.match(INCLUDE);
    return include ? flatten(include[1], roots, seen) : "";
  });
}

function analyze(relative, roots) {
  const html = flatten(relative, roots);
  const stack = [];
  const htmlErrors = [];
  const scripts = [];
  let script = null;
  const tagPattern = /<!--[\s\S]*?-->|<![^>]*>|<([/!?]?)([A-Za-z][A-Za-z0-9:-]*)([^>]*)>/g;

  for (const match of html.matchAll(tagPattern)) {
    const [, closing, rawTag, attributes] = match;
    const tag = rawTag.toLowerCase();
    if (match[0].startsWith("<!--") || match[0].startsWith("<!") || closing === "?") continue;

    if (closing === "/") {
      if (script && tag !== "script") continue;
      if (VOID.has(tag)) continue;
      while (stack.length && OPTIONAL_END.has(stack[stack.length - 1]) && stack[stack.length - 1] !== tag) {
        stack.pop();
      }
      if (stack.length && stack[stack.length - 1] === tag) {
        if (tag === "script" && script) {
          scripts.push({
            source: html.slice(script.sourceStart, match.index),
            line: script.line,
          });
          script = null;
        }
        stack.pop();
      } else {
        htmlErrors.push(`unexpected </${tag}>`);
      }
      continue;
    }

    if (closing === "!") continue;
    if (tag === "script") {
      const src = /\bsrc\s*=/i.test(attributes);
      const typeMatch = attributes.match(/\btype\s*=\s*["']([^"']*)["']/i);
      const type = typeMatch ? typeMatch[1].toLowerCase() : "";
      if (!src && JS_TYPES.has(type)) {
        const position = html.slice(0, match.index).split("\n").length;
        script = { sourceStart: match.index + match[0].length, line: position };
      }
    }

    if (script && tag !== "script") continue;
    if (!VOID.has(tag) && !/\/\s*$/.test(attributes)) stack.push(tag);
  }

  for (const tag of stack) {
    if (!OPTIONAL_END.has(tag)) htmlErrors.push(`<${tag}> is never closed`);
  }

  return { htmlErrors, scripts };
}

describe.each(["xb3", "xb6"])("JST browser syntax: %s", (variant) => {
  const jstRoot = path.join(STYLES, variant, "jst");
  const roots = variant === "xb6"
    ? [path.join(STYLES, "xb3", "jst"), jstRoot]
    : [jstRoot];
  const sources = [];

  function collect(directory) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        if (!(variant === "xb6" && path.basename(full) === "includes")) collect(full);
      } else if (entry.isFile() && entry.name.endsWith(".jst") && path.basename(directory) !== "includes") {
        sources.push(path.relative(jstRoot, full).split(path.sep).join("/"));
      }
    }
  }
  collect(jstRoot);

  test.each(sources)(`valid HTML and inline JavaScript: %s`, (relative) => {
    const { htmlErrors, scripts } = analyze(relative, roots);
    expect(htmlErrors).toEqual([]);

    for (const script of scripts) {
      expect(() => new vm.Script(script.source)).not.toThrow();
    }
  });
});
