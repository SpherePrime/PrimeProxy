const fs = require("node:fs");
const path = require("node:path");

const repoRoot = path.resolve(__dirname, "..", "..", "..");
const requiredFiles = [
  "resources/bin-windows/x86_64/winws2.exe",
  "resources/bin-windows/x86_64/WinDivert.dll",
  "resources/bin-windows/x86_64/WinDivert64.sys",
  "resources/bin-windows/x86_64/cygwin1.dll",
  "resources/bin-windows/x86_64/ip2net.exe",
  "resources/bin-windows/x86_64/mdig.exe",
  "resources/bin-windows/x86_64/killall.exe",
];

const invalid = requiredFiles.filter((file) => {
  const filePath = path.join(repoRoot, file);
  return !fs.existsSync(filePath) || !fs.statSync(filePath).isFile() || fs.statSync(filePath).size === 0;
});
if (invalid.length > 0) {
  console.error("Отсутствуют или повреждены обязательные файлы Windows-движка:");
  for (const file of invalid) console.error(`  ${file}`);
  process.exitCode = 1;
}
