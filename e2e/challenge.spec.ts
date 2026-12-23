import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Recover',
  level: 'Advanced',
  kit: 'adaptor-gate-python-kit.zip',
  reading: '#further-reading',
  readingItems: 5,
  define: 'def recover(oracle) -> bytes:',
  /** Programs that break a rule of the game, and words the error must contain. The first exercise is selected. */
  misuse: [
    { body: 'return oracle.info("T")["T"]', says: /nothing between the parentheses/ },
    { body: 'return [oracle.info() for _ in range(9)][0]["T"]', says: /at most 8 calls/ },
    { body: 'return 7', says: /must return the secret t as one bytes value of 32 bytes/ },
    { body: 'return bytes(31)', says: /the secret t must be exactly 32 bytes, but you returned 31/ },
    { body: 'return 2 ** 255', says: /too large to send/ },
  ],
};

/** A worked solution with one part changed. The part must be there, or the changed program would prove nothing. */
function changed(path: string, part: string, instead: string): string {
  const source = program(path);
  if (source.split(part).length !== 2) throw new Error(`${path} does not contain this exactly once: ${part}`);
  return source.replace(part, instead);
}

const EXTRACT = 'solutions/extract_secret.py';
const COMPLETE = 'solutions/complete_signature.py';

/**
 * Each control leaves out the step that uses the other value. Without the subtraction the answer is s
 * itself, and s·G = T has a chance of about 1/n. Without t the answer is the pre-signature, which the
 * verifier refuses unless t is 0. So neither wins one of 10 games.
 */
const EXERCISES = [
  {
    id: 'adaptor-extract-secret',
    starter: program('starters/extract_secret.py'),
    solution: program(EXTRACT),
    control: changed(EXTRACT, 't = s - s_hat', 't = s'),
    controlSays: 'Not the secret behind T',
  },
  {
    id: 'adaptor-complete-signature',
    starter: program('starters/complete_signature.py'),
    solution: program(COMPLETE),
    control: changed(COMPLETE, ' + sign_of(pre_a) * t', ''),
    controlSays: 'This is still the pre-signature',
  },
];

test.describe('Python Challenge, this lab', () => {
  test.describe.configure({ timeout: 240_000 });

  /** Distance in pixels from the bottom of the sticky site header to the top of the panel. */
  const belowHeader = (page: Page): Promise<number> => page.evaluate(() =>
    document.querySelector('#challenge')!.getBoundingClientRect().top
      - document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom);

  /*
   * The lesson of this lab: a program that ignores the sign wins about half of the games.
   *
   * First exercise: always s - s_hat. It is right exactly when R + T has an even y. For random nonces
   * and secrets the chance of that is 1/2 - 1/(n - 1). Second exercise: the sign is ignored in both
   * steps. That is right exactly when both points R + T have the same parity, which is again 1/2 up to
   * about 1/n. With chance 1/2 per game, 20 games give 0 or 20 wins with a chance of 2 / 2^20, about
   * one in 500,000. So from 1 to 19 wins is what theory says, and it also shows that both cases occur.
   */
  for (const [index, ignored] of [
    changed(EXTRACT, 'if pre["parity"] == "odd":', 'if False:'),
    changed(COMPLETE, 'return 1 if pre["parity"] == "even" else -1', 'return 1'),
  ].entries()) {
    test(`${EXERCISES[index]!.id}: a program that ignores the sign wins some games and loses others`, async ({ page }) => {
      await page.goto('./#challenge');
      await page.locator('#student-exercise').selectOption(EXERCISES[index]!.id);
      const won = await wins(page, ignored, 20);
      expect(won).toBeGreaterThanOrEqual(1);
      expect(won).toBeLessThanOrEqual(19);
      // Every lost game is lost because of the sign, and the text for the student says so.
      const trial = await page.locator('#student-trial').innerText();
      expect(trial).toMatch(index === 0 ? /Secret extracted|Right number, wrong sign/ : /Ledger A accepted your signature|Right secret, wrong sign/);
    });
  }

  // Python starts again after every error, so these two have a test of their own and do not lengthen the shared one.
  test('the first exercise refuses text and a whole signature', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    return "7"\n`, /must return the secret t as one bytes value of 32 bytes/);
    await expectError(page, `${LAB.define}\n    return oracle.info()["ledger_b"]["signature"]\n`, /the secret t must be exactly 32 bytes, but you returned 64/);
  });

  test('the second exercise refuses answers of the wrong shape', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(EXERCISES[1]!.id);
    await expectError(page, `${LAB.define}\n    return oracle.info()["T"]\n`, /the completed signature must be exactly 64 bytes, but you returned 32/);
    await expectError(page, `${LAB.define}\n    return oracle.info()["T"], bytes(32)\n`, /must return the completed signature as one bytes value of 64 bytes/);
    expect(await wins(page, EXERCISES[1]!.solution)).toBe(10);
    await expect(page.locator('#student-trial')).toContainText('Ledger A accepted your signature');
  });

  test('the quick reference names this lab’s return shape', async ({ page }) => {
    await page.goto('./#challenge');
    const reference = page.locator('#student-python-reference');
    await reference.locator('summary').click();
    await expect(reference).toContainText('recover returns one bytes value. In the first exercise it is t: return t.to_bytes(32, "big")');
    await expect(reference).not.toContainText('return m, t');
  });

  test('the Challenge is the last tab, the keyboard reaches it, and nothing on the page redraws it', async ({ page }) => {
    await page.goto('.');
    // The strip's number (07) is aria-hidden, so the tab is named by its title alone.
    await expect(page.locator('[role="tab"]').last()).toHaveAccessibleName('Challenge');
    await expect(page.locator('#panel-challenge')).toBeHidden();
    await expect(page.locator('#challenge')).toBeEmpty();
    await page.locator('#tab-relation').focus();
    await page.keyboard.press('End');
    await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#tab-challenge')).toBeFocused();
    await expect(page).toHaveURL(/#challenge$/);
    await page.locator('#student-code').fill('# my own program');
    await page.locator('#tab-challenge').focus();
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('#tab-relation')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#panel-challenge')).toBeHidden();
    await expect(page).toHaveURL(/#e=relation$/);
    await page.keyboard.press('ArrowLeft');
    await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#student-code')).toHaveValue('# my own program');
    // Back and Forward move between the tabs, and Reset all resets the exhibits only.
    await page.goBack();
    await expect(page.locator('#tab-relation')).toHaveAttribute('aria-selected', 'true');
    await page.goForward();
    await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#student-code')).toHaveValue('# my own program');
    await page.locator('#btn-reset-all').click();
    await expect(page.locator('#tab-relation')).toHaveAttribute('aria-selected', 'true');
    await page.locator('#tab-challenge').click();
    await expect(page.locator('#student-code')).toHaveValue('# my own program');
  });

  test('“Skip to content” keeps the Challenge tab and the student’s program', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill('# my own program');
    await page.locator('.cl-skip-link').focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#panel-challenge')).toBeFocused();
    await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#student-code')).toHaveValue('# my own program');
  });

  test('the Challenge link leaves the exhibits as they are', async ({ page }) => {
    await page.goto('./#e=relation&stage=2');
    await expect(page.locator('#panel-relation')).toBeVisible();
    const before = await page.locator('#panel-relation').innerHTML();
    await page.locator('.challenge-callout a').click();
    await expect(page.locator('#panel-challenge')).toBeVisible();
    await page.goBack();
    await expect(page).toHaveURL(/#e=relation&stage=2$/);
    expect(await page.locator('#panel-relation').innerHTML()).toBe(before);
  });

  test('a Challenge link and a shared-program link both show the panel’s title below the site header', async ({ page, context }) => {
    await page.goto('./#challenge');
    await expect(page.locator('#student-code')).toBeVisible();
    await expect.poll(() => belowHeader(page)).toBeLessThan(40);
    expect(await belowHeader(page)).toBeGreaterThanOrEqual(0);

    await page.locator('#student-share').click();
    const shared = await context.newPage();
    await shared.goto(await page.locator('#student-share-link').inputValue());
    await expect(shared.locator('#student-share-status')).toContainText('Loaded a shared program');
    await expect(shared.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expect.poll(() => belowHeader(shared)).toBeLessThan(40);
    expect(await belowHeader(shared)).toBeGreaterThanOrEqual(0);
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
