import {createServer} from 'node:http';
import {DomainError, fail} from './model.mjs';
import {generateSigningKeypair, keypairFromPrivatePem} from './signing.mjs';

const MAX_BODY = 256 * 1024;

function send(response, status, value) {
  const body = `${JSON.stringify(value)}\n`;
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  response.end(body);
}

async function readJson(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY) {
      throw new DomainError('body_too_large', '请求体过大', {status: 413});
    }
    chunks.push(chunk);
  }
  if (size === 0) return {};
  let value;
  try {
    value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    fail('invalid_json', '请求体不是 JSON', {status: 400});
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    fail('invalid_json', '请求体必须是对象', {status: 400});
  }
  return value;
}

function bearer(request) {
  const header = request.headers.authorization;
  if (typeof header !== 'string') return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match ? match[1] : null;
}

/**
 * 本地联调 HTTP 服务。所有改变状态的接口都要 Bearer 会话；
 * 设备回执则必须带设备自己的签名信封，服务端不接受"用人会话代替设备"。
 */
export function createGatewayServer({gateway, hooks = {}}) {
  const routes = [];

  const route = (method, pattern, handler) => {
    routes.push({method, pattern, handler});
  };

  route('POST', /^\/v1\/login$/, async ({body}) => {
    const login = gateway.login(body.person, {ttlMs: body.ttlMs});
    return {status: 201, body: login};
  });

  route('POST', /^\/v1\/devices\/([^/]+)\/identity$/, async ({params, body, session}) => {
    return {status: 200, body: gateway.registerDevice(session, {unit: params[0], publicKey: body.publicKey})};
  });

  route('POST', /^\/v1\/gates$/, async ({body, session}) => {
    const gate = gateway.prepare(session, {
      at: body.at, gateNonce: body.gateNonce, label: body.label,
    });
    hooks.onGate?.(gate);
    return {status: 201, body: gate};
  });

  route('POST', /^\/v1\/gates\/([^/]+)\/guard-confirmation$/, async ({params, body, session}) => {
    return {
      status: 200,
      body: gateway.confirmGuard(session, {
        gateId: params[0], guardSession: body.guardSession, at: body.at,
      }),
    };
  });

  route('POST', /^\/v1\/gates\/([^/]+)\/guard-arrival$/, async ({params, body, session}) => {
    return {status: 200, body: gateway.guardArrive(session, {gateId: params[0], at: body.at})};
  });

  route('POST', /^\/v1\/gates\/([^/]+)\/activations$/, async ({params, body, session}) => {
    const result = gateway.activate(session, {
      gateId: params[0], unit: body.unit, intent: body.intent, at: body.at,
    });
    hooks.onActivation?.(result);
    return {status: 201, body: result};
  });

  route('POST', /^\/v1\/activations\/([^/]+)\/retry$/, async ({params, body, session}) => {
    return {
      status: 200,
      body: gateway.retryGrant(session, {
        activationId: params[0], windowMs: body.windowMs, at: body.at,
      }),
    };
  });

  route('POST', /^\/v1\/gates\/([^/]+)\/unit-exit$/, async ({params, body, session}) => {
    return {
      status: 200,
      body: gateway.declareUnitExit(session, {
        gateId: params[0], activationId: body.activationId, at: body.at, basis: body.basis,
      }),
    };
  });

  route('POST', /^\/v1\/gates\/([^/]+)\/unit-replacement$/, async ({params, body, session}) => {
    return {
      status: 201,
      body: gateway.replaceUnit(session, {
        gateId: params[0],
        unit: body.unit,
        at: body.at,
        reason: body.reason,
        previousActivationId: body.previousActivationId,
      }),
    };
  });

  route('POST', /^\/v1\/gates\/([^/]+)\/stops$/, async ({params, body, session}) => {
    return {
      status: 201,
      body: gateway.requestStop(session, {
        gateId: params[0], at: body.at, mode: body.mode, stage: body.stage,
      }),
    };
  });

  route('POST', /^\/v1\/stops\/([^/]+)\/receipt$/, async ({params, body, session}) => {
    return {
      status: 200,
      body: gateway.stopReceipt(session, {stopId: params[0], envelope: body.envelope}),
    };
  });

  route('POST', /^\/v1\/guards\/leave$/, async ({body, session}) => {
    return {status: 200, body: gateway.guardLeave(session, {at: body.at})};
  });

  route('POST', /^\/v1\/gates\/([^/]+)\/handover$/, async ({params, body, session}) => {
    return {
      status: 200,
      body: gateway.handover(session, {
        gateId: params[0], fromGuardSession: body.fromGuardSession, at: body.at,
      }),
    };
  });

  route('POST', /^\/v1\/gates\/([^/]+)\/stage-verification$/, async ({params, body, session}) => {
    return {
      status: 200,
      body: gateway.verifyStage(session, {
        gateId: params[0], stage: body.stage, at: body.at, evidence: body.evidence,
      }),
    };
  });

  route('GET', /^\/v1\/gates\/([^/]+)\/desk$/, async ({params, query, session}) => {
    return {
      status: 200,
      body: gateway.deskView(session, {
        gateId: params[0],
        unit: query.get('unit') ?? undefined,
        at: query.has('at') ? Number(query.get('at')) : undefined,
      }),
    };
  });

  route('GET', /^\/v1\/audit$/, async ({query}) => ({
    status: 200,
    body: {
      confirmations: gateway.audit({
        course: query.get('course') ?? undefined,
        from: query.has('from') ? Number(query.get('from')) : undefined,
        to: query.has('to') ? Number(query.get('to')) : undefined,
      }),
    },
  }));

  route('GET', /^\/v1\/stops$/, async ({query}) => ({
    status: 200,
    body: {
      stops: gateway.stopReceipts({
        unit: query.get('unit') ?? undefined,
        activationId: query.get('activationId') ?? undefined,
      }),
    },
  }));

  route('GET', /^\/v1\/receipts$/, async ({query}) => ({
    status: 200,
    body: {receipts: gateway.receipts({unit: query.get('unit') ?? undefined})},
  }));

  // 设备回执：签名信封本身就是身份，不需要（也不接受）人会话替代。
  route('POST', /^\/v1\/device-reports$/, async ({body}) => ({
    status: 202,
    body: gateway.deviceReport(body.envelope ?? body),
  }));

  const server = createServer(async (request, response) => {
    const url = new URL(request.url ?? '/', 'http://localhost');
    const path = url.pathname;
    try {
      for (const item of routes) {
        if (item.method !== request.method) continue;
        const match = item.pattern.exec(path);
        if (!match) continue;
        const body = request.method === 'GET' ? {} : await readJson(request);
        const session = bearer(request);
        const result = await item.handler({
          params: match.slice(1).map(decodeURIComponent),
          body,
          query: url.searchParams,
          session,
          request,
        });
        return send(response, result.status, result.body);
      }
      send(response, 404, {error: {code: 'not_found', message: '没有这个接口'}});
    } catch (error) {
      if (error instanceof DomainError) {
        send(response, error.details?.status ?? 400, {
          error: {code: error.code, message: error.message, details: error.details ?? {}},
        });
        return;
      }
      send(response, 500, {error: {code: 'internal_error', message: '服务端错误'}});
    }
  });

  return server;
}

export function serverKeypair(privatePem) {
  return privatePem ? keypairFromPrivatePem(privatePem) : generateSigningKeypair();
}
