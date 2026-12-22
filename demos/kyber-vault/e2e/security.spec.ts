import { expect, test } from '@playwright/test';

test('production page enforces CSP with no third-party runtime requests', async ({ page }) => {
  const requestedUrls: string[] = [];
  const browserErrors: string[] = [];

  page.on('request', (request) => requestedUrls.push(request.url()));
  page.on('pageerror', (error) => browserErrors.push(error.message));
  page.on('console', (message) => {
    if (message.type() === 'error') browserErrors.push(message.text());
  });

  await page.addInitScript(() => {
    const violations: string[] = [];
    Object.defineProperty(globalThis, '__cspViolations', {
      value: violations,
      configurable: false,
    });
    document.addEventListener('securitypolicyviolation', (event) => {
      violations.push(
        [event.effectiveDirective, event.blockedURI, event.sourceFile].filter(Boolean).join(' | '),
      );
    });
  });

  await page.goto('.');
  await expect(page.getByRole('heading', { name: 'ML-KEM', level: 1 })).toBeVisible();

  const policy = await page
    .locator('meta[http-equiv="Content-Security-Policy"]')
    .getAttribute('content');
  // The policy was loosened for the Challenge, so that student Python runs in the page: script-src
  // adds 'unsafe-inline', 'wasm-unsafe-eval' and blob:, connect-src allows the page's own origin
  // (the Python files), and worker-src allows 'self' and blob:. Nothing else changed.
  const directives = Object.fromEntries(
    policy!.split(';').map((part) => part.trim().split(/\s+/)).filter(([name]) => name).map(([name, ...sources]) => [name, sources]),
  );
  expect(directives).toEqual({
    'default-src': ["'none'"],
    'script-src': ["'self'", "'unsafe-inline'", "'wasm-unsafe-eval'", 'blob:'],
    'style-src': ["'self'"],
    'img-src': ["'self'"],
    'font-src': ["'self'"],
    'connect-src': ["'self'"],
    'object-src': ["'none'"],
    'base-uri': ["'none'"],
    'form-action': ["'none'"],
    'manifest-src': ["'self'"],
    'media-src': ["'none'"],
    'worker-src': ["'self'", 'blob:'],
  });
  // No host in any directive: every source is a keyword or the blob: scheme.
  for (const source of Object.values(directives).flat()) {
    expect(source).toMatch(/^('self'|'none'|'unsafe-inline'|'wasm-unsafe-eval'|blob:)$/);
  }
  // 'unsafe-eval' must not appear on its own; it is only part of 'wasm-unsafe-eval'.
  expect(Object.values(directives).flat()).not.toContain("'unsafe-eval'");
  expect(policy!.replaceAll("'wasm-unsafe-eval'", '')).not.toContain('unsafe-eval');
  expect(directives['connect-src']).toEqual(["'self'"]);
  expect(directives['style-src']).not.toContain("'unsafe-inline'");

  await expect(page.locator('script:not([src]), style, [style]')).toHaveCount(0);

  const pageOrigin = new URL(page.url()).origin;
  const thirdPartyRequests = requestedUrls.filter((url) => {
    const parsed = new URL(url);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.origin !== pageOrigin;
  });
  expect(thirdPartyRequests).toEqual([]);

  const violations = await page.evaluate(
    () => (globalThis as typeof globalThis & { __cspViolations: string[] }).__cspViolations,
  );
  expect(violations).toEqual([]);
  expect(browserErrors).toEqual([]);
});

test('student Python runs under the policy and reaches no other site', async ({ page }) => {
  test.setTimeout(180_000);
  const requestedUrls: string[] = [];
  page.on('request', (request) => requestedUrls.push(request.url()));
  await page.addInitScript(() => {
    if (window.top !== window) return;
    const violations: string[] = [];
    Object.defineProperty(globalThis, '__cspViolations', { value: violations, configurable: false });
    document.addEventListener('securitypolicyviolation', (event) => {
      violations.push([event.effectiveDirective, event.blockedURI].filter(Boolean).join(' | '));
    });
  });
  await page.goto('./#challenge');
  await page.locator('#student-code').fill(
    'def recover(oracle) -> list[int]:\n    print(len(oracle.info()["public_key"]))\n    return [0] * 128\n',
  );
  await page.locator('#student-trials').fill('10');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 120_000 });
  await expect(page.locator('#student-output')).toContainText('224');

  const pageOrigin = new URL(page.url()).origin;
  expect(requestedUrls.filter((url) => /^https?:/.test(url) && new URL(url).origin !== pageOrigin)).toEqual([]);
  const violations = await page.evaluate(
    () => (globalThis as typeof globalThis & { __cspViolations: string[] }).__cspViolations,
  );
  expect(violations).toEqual([]);
});
