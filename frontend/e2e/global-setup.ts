import { mkdir, rm, writeFile } from "node:fs/promises";

export default async function globalSetup() {
  const sourceDirectory = "/tmp/aipentest-e2e-source";
  await rm(sourceDirectory, { recursive: true, force: true });
  await mkdir(sourceDirectory, { recursive: true });
  await writeFile(
    `${sourceDirectory}/app.py`,
    [
      "from flask import request",
      "from repository import search",
      "",
      "@app.get('/search')",
      "def search_items():",
      "    query = request.args.get('q')",
      "    return search(query)",
      "",
      "@app.get('/fetch')",
      "def fetch_url():",
      "    import requests",
      "    url = request.args.get('url')",
      "    return requests.get(url).text",
      "",
    ].join("\n"),
    "utf8",
  );
  await writeFile(
    `${sourceDirectory}/repository.py`,
    [
      "def search(value):",
      "    cursor.execute(f'SELECT * FROM items WHERE name={value}')",
      "    return cursor.fetchall()",
      "",
    ].join("\n"),
    "utf8",
  );
  await writeFile(
    `${sourceDirectory}/.env`,
    "API_KEY=real-e2e-secret-value\nDEBUG=true\n",
    "utf8",
  );
}
