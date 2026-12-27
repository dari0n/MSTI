import assert from 'node:assert/strict'
import { afterEach, test } from 'node:test'
import { api, request, ApiError, setCsrfToken, errorMessage } from '../src/lib/api.ts'

afterEach(() => {
  setCsrfToken('')
  delete globalThis.window
})

for (const [method, path, csrf] of [
  ['GET', '/sources', false], ['HEAD', '/sources', false],
  ['POST', '/auth/login', false], ['POST', '/auth/register', false],
  ['POST', '/sources', true], ['PATCH', '/sources/1', true], ['DELETE', '/sources/1', true]
]) {
  test(method + ' ' + path + ' applies session and CSRF rules', async t => {
    setCsrfToken('test-only')
    const fetch = t.mock.method(globalThis, 'fetch', async () => new Response(null, {status: 204}))
    const result = method === 'HEAD' ? await request(path, {method: 'head'})
      : await api[method.toLowerCase()](path, {name: 'abc'})
    assert.equal(result, undefined)
    const [url, init] = fetch.mock.calls[0].arguments
    assert.equal(url, '/api/v1' + path)
    assert.equal(init.method, method)
    assert.equal(init.credentials, 'same-origin')
    assert.equal(init.headers.get('X-CSRF-Token'), csrf ? 'test-only' : null)
    if (!['GET', 'HEAD'].includes(method)) {
      assert.equal(init.headers.get('content-type'), 'application/json')
      assert.deepEqual(JSON.parse(init.body), {name: 'abc'})
    }
  })
}

for (const path of ['/sources', '/auth/login', '/auth/mfa/verify', '/auth/register']) {
  test('401 session handling for ' + path, async t => {
    globalThis.window = new EventTarget()
    const listener = t.mock.fn()
    window.addEventListener('mailsec:unauthorized', listener)
    t.mock.method(globalThis, 'fetch', async () =>
      Response.json({code: 'DENIED', detail: 'blocked'}, {status: 401}))
    await assert.rejects(api.get(path), e =>
      e instanceof ApiError && e.status === 401 && e.code === 'DENIED' && e.message === 'blocked')
    assert.equal(listener.mock.callCount(), path === '/sources' ? 1 : 0)
  })
}

test('non-JSON gateway error', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('bad gateway', {status: 502}))
  await assert.rejects(api.get('/sources'), {status: 502, code: 'HTTP_ERROR'})
  assert.equal(errorMessage(null), 'Неизвестная ошибка')
})

test('optimistic concurrency header and JSON result', async t => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json({version: 3}))
  assert.deepEqual(await api.patch('/sources/1', {}, {'If-Match': '2'}), {version: 3})
  assert.equal(fetch.mock.calls[0].arguments[1].headers.get('if-match'), '2')
})

test('successful HTML fallback does not masquerade as an empty API object', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('<html>proxy</html>', {status:200}))
  await assert.rejects(api.get('/sources'), {code:'INVALID_RESPONSE'})
})

test('validation errors expose field and message without echoing the submitted input', async t => {
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    detail:[{loc:['body','name'],msg:'Required',input:'private'}]
  },{status:422}))
  await assert.rejects(api.post('/sources',{}),{message:'name — Required'})
})

test('a null error body produces an API error',async t=>{
  t.mock.method(globalThis,'fetch',async()=>Response.json(null,{status:500}))
  await assert.rejects(api.get('/sources'),{status:500,code:'HTTP_ERROR'})
})
