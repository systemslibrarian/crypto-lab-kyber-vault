import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Recover',
  level: 'Advanced',
  kit: 'kyber-vault-python-kit.zip',
  reading: '#further-reading',
  readingItems: 4,
  define: 'def recover(oracle) -> list[int]:',
  /** Programs that break a rule of the game, and words the error must contain. The unit and kit tests check every other message. */
  misuse: [
    { body: 'return oracle.info("please")', says: /nothing between the parentheses/ },
    { body: 'for _ in range(5):\n        oracle.check_many([(bytes(224), bytes(32))] * 128)\n    return [0] * 128', says: /allows 512 queries in total, and this call to oracle.check_many with 128 inputs brings your total to 640/ },
    { body: 'oracle.check_many([(bytes(224), bytes(32))] * 129)\n    return [0] * 128', says: /at most 128 pairs in one call, but your list has 129/ },
    { body: 'oracle.check_many([])\n    return [0] * 128', says: /at least one/ },
    { body: 'oracle.check(bytes(223), bytes(32))\n    return [0] * 128', says: /exactly 224 bytes \(160 for u, then 64 for v\), but you sent 223/ },
    { body: 'return bytes(128)', says: /must return a list of 128 whole numbers, each from -2 to 2/ },
    { body: 'return [3] + [0] * 127', says: /position 0 of your list is not a whole number from -2 to 2/ },
  ] as { body: string; says: RegExp }[],
};

const SOLUTION = program('solutions/key_reuse.py');

/** The control sends u = 0, so the secret never enters the decryption: every coefficient reads as 0. */
const EXERCISES = [
  {
    id: 'kyber-key-reuse',
    starter: program('starters/key_reuse.py'),
    solution: SOLUTION,
    control: SOLUTION.replace('u = encode([U_WORD] + [0] * (N - 1), DU)', 'u = encode([0] * N, DU)'),
    controlSays: 'of 128 coefficients right',
  },
];

/** The fixed servers: the worked program of the first exercise is meant to lose every game there. */
const FIXED = [
  { id: 'kyber-explicit-rejection', says: 'For each refused ciphertext the server had no key at all' },
  { id: 'kyber-implicit-rejection', says: 'fallback key J(z || c)' },
];

test.describe('Kyber Vault Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the control really differs from the solution', () => {
    expect(EXERCISES[0]!.control).not.toBe(SOLUTION);
    expect(EXERCISES[0]!.control).toContain('u = encode([0] * N, DU)');
  });

  for (const fixed of FIXED) {
    test(`${fixed.id}: the same worked program wins no game against the re-encryption check`, async ({ page }) => {
      await page.goto('./#challenge');
      await page.locator('#student-exercise').selectOption(fixed.id);
      await expect(page.locator('#student-code')).toHaveValue(EXERCISES[0]!.starter);
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(SOLUTION);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(SOLUTION);
      expect(await wins(page, SOLUTION)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText('256 of your 256 ciphertexts');
      await expect(page.locator('#student-trial')).toContainText(fixed.says);
      // 256 key checks scroll in their own box instead of stretching the page.
      const trace = page.locator('#student-trace');
      await expect(trace).toHaveAttribute('tabindex', '0');
      expect(await trace.evaluate((node) => node.scrollHeight > node.clientHeight && node.clientHeight <= 600)).toBe(true);
    });
  }

  test('the implicit-rejection exercise links to the KEM Trap lab that its explanation names', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption('kyber-implicit-rejection');
    await expect(page.locator('#student-card').getByRole('link', { name: /^KEM Trap/ })).toHaveAttribute(
      'href',
      'https://systemslibrarian.github.io/crypto-lab-kem-trap/',
    );
  });

  test('the Challenge is the last tab, keeps the program across tabs and owns the address', async ({ page }) => {
    await page.goto('.');
    const tabs = page.locator('[role="tablist"] [role="tab"]');
    await expect(tabs).toHaveCount(6);
    // The strip shows the number 06 in a span hidden from assistive technology: the tab's name is its title.
    await expect(tabs.last()).toHaveAccessibleName('Challenge');
    await expect(tabs.last()).toHaveAttribute('aria-controls', 'panel-challenge');
    await expect(page.locator('#panel-challenge')).toHaveAttribute('aria-labelledby', 'tab-challenge');
    await expect(page.locator('#panel-challenge')).toBeHidden();

    // The arrow keys move from the selected tab, so select the last exhibit first. A click
    // redraws the tab list, so put the focus back on that tab before using the keyboard.
    await page.locator('#tab-how').click();
    await page.locator('#tab-how').focus();
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('#tab-challenge')).toBeFocused();
    await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge [data-challenge-part="title"]')).toBeVisible();
    await page.keyboard.press('Home');
    await expect(page.locator('#tab-encaps')).toBeFocused();
    await expect(page).not.toHaveURL(/#challenge/);
    await page.keyboard.press('End');
    await expect(page.locator('#tab-challenge')).toBeFocused();

    await page.locator('#student-code').fill('# my own program\n');
    await page.locator('#tab-lattice').click();
    await expect(page).not.toHaveURL(/#challenge/);
    await page.locator('#tab-challenge').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#student-code')).toHaveValue('# my own program\n');
    await expect(page.locator('#challenge')).toHaveCount(1);

    // A render while the student types (here: a tab click on the open tab) keeps the caret in the editor.
    await page.locator('#student-code').click();
    await page.keyboard.press('End');
    await page.locator('#tab-challenge').evaluate((tab) => {
      const editor = document.querySelector<HTMLTextAreaElement>('#student-code')!;
      editor.focus();
      (tab as HTMLButtonElement).click();
    });
    await expect(page.locator('#student-code')).toBeFocused();
    await page.keyboard.type('x');
    await expect(page.locator('#student-code')).toHaveValue('# my own program\nx');
  });

  test('a Challenge link lands below the sticky top bar after the panel has loaded', async ({ page }) => {
    await page.goto('./#attack-challenge');
    await expect(page).toHaveURL(/#challenge$/);
    const heading = page.locator('#challenge h2').first();
    await expect(heading).toBeInViewport();
    await expect.poll(async () => {
      const bar = await page.locator('.cl-topbar').boundingBox();
      const title = await heading.boundingBox();
      return Boolean(bar && title && title.y >= bar.y + bar.height);
    }).toBe(true);
    expect(await page.locator('#challenge').evaluate((node) => getComputedStyle(node).scrollMarginTop)).toBe('80px');
  });

  test('when the panel cannot be loaded, the tab says so', async ({ page }) => {
    await page.route(/\/assets\/student-challenge-[^/]*\.js$/, (route) => route.abort());
    await page.goto('./#challenge');
    await expect(page.locator('#challenge [role="alert"]')).toHaveText(
      'The Challenge could not be loaded. Check your connection, then reload this page.',
    );
  });

  test('the quick reference says that recover returns a list of numbers', async ({ page }) => {
    await page.goto('./#challenge');
    const reference = page.locator('#student-python-reference');
    await reference.locator('summary').click();
    await expect(reference).toContainText('returns a list of 128 numbers, each from -2 to 2');
    await expect(reference).not.toContainText('recover returns bytes');
    await expect(reference).not.toContainText('byte format on the card');
    await expect(page.locator('#student-output')).toHaveAttribute('aria-label', 'Printed text');
  });

  test('the page tells students what its security policy now allows', async ({ page }) => {
    await page.goto('./#challenge');
    const note = page.locator('#student-runtime-help');
    await expect(note).toContainText('was stricter before the Challenge');
    await expect(note).toContainText('WebAssembly, inline scripts and workers from blob: addresses');
    await expect(note).toContainText('It still blocks every request to another site');
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
