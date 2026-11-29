import {readdir, readFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';

const directory = new URL('../data/', import.meta.url);

export async function readSource(name) {
  const names = await readdir(directory);
  if (!names.includes(`${name}.json`)) throw new Error('未知交换资料');
  return JSON.parse(await readFile(new URL(`${name}.json`, directory), 'utf8'));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const file = process.argv[2];
  const value = file ? await readSource(file) : (await readdir(directory)).sort();
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}
