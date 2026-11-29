#!/usr/bin/env node
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {gatewayFromConfig} from '../src/config.mjs';
import {createGatewayServer} from '../src/http.mjs';
import {readSource} from '../support/sources.mjs';

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

export async function main(argv = process.argv.slice(2)) {
  const [configPath] = argv;
  const config = configPath
    ? readJson(configPath)
    : {training: await readSource('training'), units: await readSource('units')};
  const gateway = gatewayFromConfig(config);
  const port = Number(process.env.PORT ?? 0);
  const host = process.env.HOST ?? '127.0.0.1';
  const server = createGatewayServer({gateway});
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  const {port: actual} = server.address();
  process.stdout.write(JSON.stringify({
    listening: `http://${host}:${actual}`,
    course: config.training.course,
    site: config.training.site,
  }) + '\n');
  return server;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  await main();
}
