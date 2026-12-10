// Keyboard, focus, zoom, drawer and presenter behaviour with real input events.
import { fileURLToPath } from 'node:url';
import { test, expect, open, layoutProblems, INDEX } from './helpers.mjs';

const focusedId = (page) => page.evaluate(() => document.activeElement?.id || document.activeElement?.className || document.activeElement?.tagName);

test.describe('welcome page', () => {
  test('opens by default and keeps architecture and flow links available', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto(INDEX);
    await expect(page).toHaveTitle('Welcome · AuthFlowMap');
    await expect(page.locator('#nav a[href="#home"]')).toHaveAttribute('aria-current', 'page');
    await expect(page.locator('#archSvg')).toHaveCount(0);
    const example = page.getByRole('figure', { name: 'Authorization code + PKCE' });
    await expect(example).toBeInViewport({ ratio: 1 });
    const copy = await page.locator('.welcome-copy').boundingBox();
    expect((await example.boundingBox()).x).toBeGreaterThan(copy.x + copy.width);
    const intro = (await page.locator('.welcome-copy p').allTextContents()).join(' ');
    expect(intro.match(/[.!?]+/g).length).toBeLessThanOrEqual(2);
    await page.getByRole('button', { name: 'left menu' }).click();
    await expect(page.getByRole('searchbox', { name: 'Filter flows' })).toBeFocused();
    await page.locator('#nav a[href="#architecture"]').click();
    await expect(page.locator('#archSvg')).toBeVisible();
    await expect(page.locator('#main')).toBeFocused();
    await page.locator('#nav a[href="#home"]').click();
    await page.getByRole('link', { name: 'Trace a browser sign-in' }).click();
    await expect(page.locator('#main h1')).toHaveText('Authorization code + PKCE');
    await expect(page.locator('details.briefing')).toHaveAttribute('open', '');
    await page.goBack();
    await expect(example).toBeVisible();
  });

  test('each preview message opens its matching step, not the briefing', async ({ page }) => {
    await open(page, '#home');
    for (const [message, title] of [
      ['GET /authorize', 'Redirect to the Entra authorize endpoint'],
      ['302 Found', 'Authorization code returned'],
      ['POST /token', 'Redeem code for tokens'],
      ['200 OK', 'Tokens issued'],
    ]) {
      await page.getByRole('figure').getByRole('link').filter({ hasText: message }).press('Enter');
      await expect(page.locator('#inspector h2')).toContainText(title);
      await expect(page.locator('.step-item[aria-current="step"] .t')).toHaveText(title);
      await expect(page.locator('details.briefing')).not.toHaveAttribute('open', '');
      await page.goBack();
    }
  });

  test('keeps the first action in view and opens the flow menu on a phone', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await open(page, '#home');
    expect(await layoutProblems(page)).toEqual([]);
    await expect(page.locator('#nav')).toBeHidden();
    await expect(page.getByRole('link', { name: 'Trace a browser sign-in' })).toBeInViewport({ ratio: 1 });
    const copy = await page.locator('.welcome-copy').boundingBox();
    expect((await page.getByRole('figure').boundingBox()).y).toBeGreaterThan(copy.y + copy.height);
    await page.getByRole('button', { name: 'left menu' }).click();
    await expect(page.locator('#nav')).toBeVisible();
    await expect(page.getByRole('searchbox', { name: 'Filter flows' })).toBeFocused();
    await page.locator('#nav a[href="#flow/obo"]').click();
    await expect(page.locator('#nav')).toBeHidden();
    await expect(page.locator('#main h1')).toContainText('On-behalf-of');
  });
});

test.describe('theme preferences', () => {
  for (const scheme of ['light', 'dark']) {
    test(`follows the ${scheme} system preference and subsequent changes`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: scheme });
      await page.goto(`${INDEX}#architecture`);
      await expect(page.locator('#themeSelect')).toHaveValue('system');
      await expect(page.locator('html')).toHaveAttribute('data-theme', scheme);
      const next = scheme === 'light' ? 'dark' : 'light';
      await page.emulateMedia({ colorScheme: next });
      await expect(page.locator('html')).toHaveAttribute('data-theme', next);
    });
  }

  test('remembers a manual selection until System is selected again', async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.goto(`${INDEX}#architecture`);
    await page.getByLabel('Theme', { exact: true }).selectOption('light');
    await page.reload();
    await expect(page.locator('#themeSelect')).toHaveValue('light');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await page.emulateMedia({ colorScheme: 'light' });
    await page.emulateMedia({ colorScheme: 'dark' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await page.locator('#themeSelect').selectOption('system');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await page.reload();
    await expect(page.locator('#themeSelect')).toHaveValue('system');
    await page.emulateMedia({ colorScheme: 'light' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  });

  test('validates URL and stored preferences before applying them', async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.goto(`${INDEX}#architecture`);
    await page.locator('#themeSelect').selectOption('light');
    await page.goto(`${INDEX}?theme=dark#architecture`);
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await page.goto(`${INDEX}?theme=invalid#architecture`);
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await page.evaluate(() => localStorage.setItem('authflow-theme', 'invalid'));
    await page.reload();
    await expect(page.locator('#themeSelect')).toHaveValue('system');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  });

  test('still switches themes when storage is blocked and explains that it cannot save', async ({ page }) => {
    await page.addInitScript(() => {
      Object.defineProperty(window, 'localStorage', { get() { throw new DOMException('Storage blocked', 'SecurityError'); } });
    });
    await page.emulateMedia({ colorScheme: 'light' });
    await page.goto(`${INDEX}#architecture`);
    await page.locator('#themeSelect').selectOption('dark');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await expect(page.locator('#toast')).toContainText('could not save');
  });
});

test('GitHub Pages deep links run simulations without contacting a backend', async ({ page }) => {
  const requests = [];
  await page.route('https://jinssi.github.io/**', async (route) => {
    requests.push(route.request().url());
    await route.fulfill({ path: fileURLToPath(new URL('../index.html', import.meta.url)), contentType: 'text/html' });
  });
  await page.goto('https://jinssi.github.io/AuthFlowMap/#flow/obo');
  await expect(page.locator('#main h1')).toContainText('On-behalf-of');
  await expect(page.locator('#liveStatus')).toContainText('GitHub Pages, simulation only');
  await expect(page.locator('#liveBtn')).toBeDisabled();
  await page.waitForFunction(() => document.querySelectorAll('.step-item').length > 0);
  await page.locator('#main h1').click();
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('.step-item[aria-current="step"]')).toHaveAttribute('data-i', '0');
  expect(requests).toEqual(['https://jinssi.github.io/AuthFlowMap/']);
});

test.describe('keyboard and focus', () => {
  test.use({ viewport: { width: 1920, height: 1000 } });

  test('skip link moves focus to the main content', async ({ page }) => {
    await open(page, '#architecture');
    await page.keyboard.press('Tab');
    await expect(page.locator('#skipLink')).toBeFocused();
    await page.keyboard.press('Enter');
    expect(await focusedId(page)).toBe('main');
  });

  test('space plays, arrows step, R resets, V switches the view', async ({ page }) => {
    await open(page, '#flow/obo');
    await page.locator('#main h1').click();
    await page.keyboard.press('ArrowRight');
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('.step-item[aria-current="step"]')).toHaveAttribute('data-i', '1');
    await page.keyboard.press('ArrowLeft');
    await expect(page.locator('.step-item[aria-current="step"]')).toHaveAttribute('data-i', '0');
    await page.keyboard.press('v');
    await expect(page.locator('[data-view="sequence"]')).toHaveAttribute('aria-pressed', 'true');
    await page.keyboard.press('r');
    await expect(page.locator('.step-item[aria-current="step"]')).toHaveCount(0);
    await page.keyboard.press(' ');
    await expect(page.locator('#btnPlay')).toContainText(/Pause/);
    await page.keyboard.press(' ');
    await expect(page.locator('#btnPlay')).toContainText(/Resume/);
  });

  test('inspector tabs keep focus and follow the arrow keys', async ({ page }) => {
    await open(page, '#flow/obo');
    // Step to the first hop that carries an HTTP request, so the Request tab is enabled.
    await page.evaluate(() => { for (let i = 0; i < APP.player.steps.length; i++) { APP.player.goTo(i); if (!document.querySelector('#itab-request').disabled) return; } });
    await page.locator('#itab-request').click();
    await expect(page.locator('#itab-request')).toBeFocused();
    await expect(page.locator('#itab-request')).toHaveAttribute('aria-selected', 'true');
    await page.keyboard.press('ArrowRight');
    // Disabled tabs are skipped and the arrows wrap around.
    const next = await page.evaluate(() => { const t = [...document.querySelectorAll('.insp-tabs [role=tab]')].filter((b) => !b.disabled); return t[(t.findIndex((b) => b.id === 'itab-request') + 1) % t.length].id; });
    await expect(page.locator(`#${next}`)).toBeFocused();
    await expect(page.locator(`#${next}`)).toHaveAttribute('aria-selected', 'true');
    await page.keyboard.press('Home');
    await expect(page.locator('#itab-overview')).toBeFocused();
  });

  test('diagram components are keyboard reachable', async ({ page }) => {
    await open(page, '#architecture');
    const nodes = page.locator('#archSvg .node[tabindex="0"]');
    expect(await nodes.count()).toBeGreaterThan(20);
    await nodes.first().focus();
    const name = (await nodes.first().locator('text.name').textContent()).trim();
    await page.keyboard.press('Enter');
    await expect(page.locator('#archSide')).toContainText(name);
  });

  test('architecture layout tabs follow the arrow keys and are remembered', async ({ page }) => {
    await open(page, '#architecture');
    const svg = page.locator('#archSvg');
    await expect(svg).toHaveAttribute('data-view', 'columns');
    await page.locator('#archTab-columns').focus();
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('#archTab-bowtie')).toBeFocused();
    await expect(page.locator('#archTab-bowtie')).toHaveAttribute('aria-selected', 'true');
    await expect(svg).toHaveAttribute('data-view', 'bowtie');
    await page.keyboard.press('End');
    await expect(svg).toHaveAttribute('data-view', 'hub');
    await expect(page.locator('#archVp')).toHaveAttribute('aria-labelledby', 'archTab-hub');
    await page.reload();
    await expect(page.locator('#archSvg')).toHaveAttribute('data-view', 'hub');
    await expect(page.locator('#archTab-hub')).toHaveAttribute('aria-selected', 'true');
  });

  for (const view of ['columns', 'bowtie', 'hub']) {
    test(`architecture connections appear only for the selected component, ${view}`, async ({ page }) => {
      await open(page, '#architecture');
      await page.locator(`#archTab-${view}`).click();
      const svg = page.locator('#archSvg');
      const edges = svg.locator('.arch-edge');
      const shownConnections = () => edges.evaluateAll((lines) => lines.filter((e) => {
        const style = getComputedStyle(e);
        return style.display !== 'none' && style.visibility !== 'hidden' && Number(style.opacity) > 0;
      }).map((e) => [e.dataset.a, e.dataset.b]));
      expect(await edges.count()).toBeGreaterThan(2);
      expect(await shownConnections()).toEqual([]);
      for (const actor of ['graph', 'entra']) {
        const node = svg.locator(`.node[data-actor="${actor}"]`);
        await node.focus();
        await page.keyboard.press('Enter');
        await expect(node).toHaveAttribute('aria-pressed', 'true');
        const expected = await edges.evaluateAll((lines, id) => lines.filter((e) => e.dataset.a === id || e.dataset.b === id).map((e) => [e.dataset.a, e.dataset.b]), actor);
        expect(expected.length).toBeGreaterThan(2);
        await expect.poll(shownConnections).toEqual(expected);
      }
      await page.locator(`#archTab-${view === 'hub' ? 'columns' : 'hub'}`).click();
      const shown = await shownConnections();
      expect(shown.length).toBeGreaterThan(2);
      expect(shown.every(([a, b]) => a === 'entra' || b === 'entra')).toBe(true);
      await page.reload();
      await expect(svg.locator('.node').first()).toBeVisible();
      expect(await shownConnections()).toEqual([]);
      if (view !== 'hub') {
        expect(await page.locator('.edge-legend .arch-edge').evaluateAll((lines) => lines.every((e) => getComputedStyle(e).display !== 'none' && Number(getComputedStyle(e).opacity) > 0))).toBe(true);
      }
    });
  }

  test('the architecture layouts share one zoom level', async ({ page }) => {
    await open(page, '#architecture');
    await page.locator('.arch-tools [data-z="one"]').click();
    const val = page.locator('.arch-tools .zb-val');
    await expect(val).toHaveText('100%');
    await page.locator('.arch-tools [data-z="out"]').click();
    const zoomed = await val.textContent();
    for (const view of ['bowtie', 'hub', 'columns']) {
      await page.locator(`#archTab-${view}`).click();
      await expect(val, view).toHaveText(zoomed);
    }
  });

  test('help dialog opens with ?, traps focus and returns it on Esc', async ({ page }) => {
    await open(page, '#flow/obo');
    await page.locator('#helpBtn').focus();
    await page.keyboard.press('Shift+?');
    const dlg = page.locator('#helpModal');
    await expect(dlg).toBeVisible();
    // A native modal dialog makes the page inert: Tab moves between the dialog and the browser's own UI (body here), never the page.
    const seen = new Set();
    for (let i = 0; i < 8; i++) {
      await page.keyboard.press('Tab');
      const where = await page.evaluate(() => { const a = document.activeElement; return a.closest('#helpModal') ? `dialog:${a.id || a.tagName}` : a === document.body ? 'browser' : `page:${a.id || a.className || a.tagName}`; });
      expect(where).not.toMatch(/^page:/);
      seen.add(where);
    }
    expect(seen).toContain('dialog:helpClose');
    await page.keyboard.press('Escape');
    await expect(dlg).toBeHidden();
    await expect(page.locator('#helpBtn')).toBeFocused();
  });

  test('help dialog fits a small zoomed window and can be closed', async ({ page }) => {
    await page.setViewportSize({ width: 911, height: 467 });
    await open(page, '#architecture');
    await page.locator('#helpBtn').click();
    const close = page.locator('#helpModal button', { hasText: /close/i }).last();
    await close.scrollIntoViewIfNeeded();
    await expect(close).toBeInViewport();
    await close.click();
    await expect(page.locator('#helpModal')).toBeHidden();
  });
});

test.describe('side menu', () => {
  test('filters flow titles, descriptions and groups without changing the open flow', async ({ page }) => {
    await page.setViewportSize({ width: 1920, height: 1000 });
    await open(page, '#flow/obo');
    const filter = page.getByRole('searchbox', { name: 'Filter flows' });
    await filter.fill('  ON-PREMISES   OAUTH  ');
    await expect(page.locator('#nav .nav-item[href="#flow/hybrid-signin"]')).toBeVisible();
    await expect(page.locator('#nav .nav-item[href="#flow/obo"]')).toBeHidden();
    await expect(page.locator('#ng-agent').locator('..')).toBeHidden();
    await expect(page.locator('#nav .nav-item[href="#architecture"]')).toBeVisible();
    await expect(page.locator('#nav .nav-item[href="#reference"]')).toBeVisible();
    await expect(page).toHaveURL(/#flow\/obo$/);
    await expect(page.locator('#navFilterCount')).toContainText('flows');
    await filter.fill('Standard OAuth / OIDC');
    await expect(page.locator('#nav .nav-item[href="#flow/obo"]')).toBeVisible();
    await expect(page.locator('#nav .nav-item[href="#flow/device-sso"]')).toBeHidden();
    await page.getByRole('button', { name: 'Clear', exact: true }).click();
    await expect(filter).toBeFocused();
    await expect(page.locator('#nav .nav-item[href="#flow/device-sso"]')).toBeVisible();
    await expect(page.locator('#navFilterCount')).toBeEmpty();
  });

  test('reports no matches and Escape restores the list before closing the drawer', async ({ page }) => {
    await page.setViewportSize({ width: 911, height: 467 });
    await open(page, '#flow/obo');
    await page.keyboard.press('n');
    const filter = page.getByRole('searchbox', { name: 'Filter flows' });
    await expect(filter).toBeFocused();
    await expect(filter).toHaveValue('');
    await filter.fill('no-such-flow-xyz');
    await expect(page.locator('#navFilterCount')).toHaveText('No matching flows');
    await expect(page.locator('#nav .nav-item[data-search]:visible')).toHaveCount(0);
    await page.keyboard.press('Escape');
    await expect(filter).toHaveValue('');
    await expect(page.locator('#nav')).toBeVisible();
    await expect(page.locator('#nav .nav-item[href="#flow/obo"]')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('#nav')).toBeHidden();
    await expect(page.locator('#navBtn')).toBeFocused();
  });

  test('retains the filter when navigating and reopening the drawer', async ({ page }) => {
    await page.setViewportSize({ width: 911, height: 467 });
    await open(page, '#architecture');
    await page.locator('#navBtn').click();
    const filter = page.getByRole('searchbox', { name: 'Filter flows' });
    await filter.fill('hybrid');
    await page.locator('#nav .nav-item[href="#flow/hybrid-signin"]').click();
    await expect(page).toHaveTitle(/On-premises identity, cloud OAuth/);
    await page.locator('#navBtn').click();
    await expect(filter).toHaveValue('hybrid');
    await expect(filter).toBeFocused();
    await expect(page.locator('#nav .nav-item[href="#flow/hybrid-signin"]')).toHaveAttribute('aria-current', 'page');
  });

  test('docks on a wide screen and hides with N', async ({ page }) => {
    await page.setViewportSize({ width: 1920, height: 1000 });
    await open(page, '#architecture');
    const btn = page.locator('#navBtn');
    await expect(page.locator('#nav')).toBeVisible();
    await expect(btn).toHaveAttribute('aria-expanded', 'true');
    await page.locator('#main h1').click();
    await page.keyboard.press('n');
    await expect(page.locator('#nav')).toBeHidden();
    await expect(btn).toHaveAttribute('aria-expanded', 'false');
  });

  test('becomes a drawer on a zoomed laptop', async ({ page }) => {
    await page.setViewportSize({ width: 911, height: 467 });
    await open(page, '#flow/obo');
    const nav = page.locator('#nav'), btn = page.locator('#navBtn');
    await expect(nav).toBeHidden();
    await btn.click();
    await expect(nav).toBeVisible();
    await expect(btn).toHaveAttribute('aria-expanded', 'true');
    expect(await page.evaluate(() => !!document.activeElement.closest('#nav'))).toBe(true);
    await page.keyboard.press('Escape');
    await expect(nav).toBeHidden();
    await expect(btn).toBeFocused();
    // The scrim closes it, and so does picking a page.
    await btn.click();
    await page.mouse.click(880, 300);
    await expect(nav).toBeHidden();
    await btn.click();
    await nav.locator('a[href="#architecture"]').click();
    await expect(nav).toBeHidden();
    await expect(page).toHaveTitle(/Architecture/);
  });
});

test.describe('diagram zoom', () => {
  test.use({ viewport: { width: 1280, height: 667 } });

  test('buttons and keys zoom, 0 fits, and the level survives a reload', async ({ page }) => {
    await open(page, '#flow/obo');
    const val = page.locator('#main .zb-val');
    const fit = await val.textContent();
    await page.locator('[data-z="in"]').click();
    await expect(val).not.toHaveText(fit);
    await expect(page.locator('[data-z="fit"]')).toHaveAttribute('aria-pressed', 'false');
    await page.locator('[data-z="one"]').click();
    await expect(val).toHaveText('100%');
    await page.locator('#main h1').click();
    await page.keyboard.press('+');
    await expect(val).toHaveText('125%');
    await page.reload();
    await page.waitForFunction(() => document.querySelectorAll('.step-item').length > 0);
    await expect(page.locator('#main .zb-val')).toHaveText('125%');
    await page.locator('#main h1').click();
    await page.keyboard.press('0');
    await expect(page.locator('[data-z="fit"]')).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('#main .zb-val')).toHaveText(fit);
  });

  test('Ctrl+wheel zooms and dragging pans without clicking a component', async ({ page }) => {
    await open(page, '#flow/obo');
    await page.locator('[data-z="one"]').click();
    await page.locator('[data-z="in"]').click();
    await page.locator('[data-z="in"]').click();
    const vp = page.locator('#stageView');
    await expect(vp).toHaveClass(/pannable/);
    await expect(vp).toHaveAttribute('tabindex', '0');
    const box = await vp.boundingBox();
    const cx = box.x + box.width / 2, cy = box.y + box.height / 2;
    const before = await vp.evaluate((v) => [v.scrollLeft, v.scrollTop]);
    await page.evaluate(() => { window.__nodeClicks = 0; document.querySelectorAll('#stageView .node').forEach((n) => n.addEventListener('click', () => window.__nodeClicks++)); });
    await page.mouse.move(cx, cy);
    await page.mouse.down();
    await page.mouse.move(cx - 150, cy - 60, { steps: 8 });
    await page.mouse.up();
    const after = await vp.evaluate((v) => [v.scrollLeft, v.scrollTop]);
    expect(after[0]).toBeGreaterThan(before[0]);
    expect(await page.evaluate(() => window.__nodeClicks)).toBe(0);
    const s0 = await page.evaluate(() => APP.player.zoom.scale);
    await page.keyboard.down('Control');
    await page.mouse.wheel(0, -300);
    await page.keyboard.up('Control');
    await expect.poll(() => page.evaluate(() => APP.player.zoom.scale)).toBeGreaterThan(s0);
  });

  test('fit never draws component names smaller than 12px', async ({ page }) => {
    await page.setViewportSize({ width: 911, height: 467 });
    await open(page, '#flow/multi-agent');
    const k = await page.evaluate(() => { const s = document.querySelector('#stageView .stage-svg'); return s.getBoundingClientRect().width / s.viewBox.baseVal.width; });
    expect(k * 14).toBeGreaterThanOrEqual(11.9);
  });
});

test.describe('presenter mode', () => {
  test.use({ viewport: { width: 1920, height: 1000 } });

  test('P enlarges the diagram and hides the side menu and briefing, Esc leaves', async ({ page }) => {
    await open(page, '#flow/obo');
    const scale = () => page.evaluate(() => APP.player.zoom.scale);
    await page.locator('#main h1').click();
    await page.keyboard.press('p');
    await expect(page.locator('#btnPresent')).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('.briefing')).toBeHidden();
    await expect(page.locator('#nav')).toBeHidden();
    expect(await scale() * 14).toBeGreaterThanOrEqual(15.9);
    await page.keyboard.press('Escape');
    await expect(page.locator('#btnPresent')).toHaveAttribute('aria-pressed', 'false');
    await expect(page.locator('.briefing')).toBeVisible();
    await expect(page.locator('#nav')).toBeVisible();
  });
});

test.describe('sequence view', () => {
  test.use({ viewport: { width: 911, height: 467 }, deviceScaleFactor: 1.5 });

  test('component header stays put while the diagram scrolls', async ({ page }) => {
    await open(page, '#flow/multi-agent');
    await page.locator('[data-view="sequence"]').click();
    const vp = page.locator('#stageView');
    await vp.evaluate((v) => { v.scrollTop = 250; v.scrollLeft = 120; });
    const r = await page.evaluate(() => {
      const v = document.querySelector('#stageView'), h = v.querySelector('.seq-sticky svg'), b = v.querySelector('.stage-svg');
      return { headTop: h.getBoundingClientRect().top - v.getBoundingClientRect().top, dx: h.getBoundingClientRect().left - b.getBoundingClientRect().left };
    });
    expect(Math.abs(r.headTop)).toBeLessThan(1);
    expect(Math.abs(r.dx)).toBeLessThan(1);
  });
});

test.describe('reduced motion', () => {
  test.use({ viewport: { width: 1920, height: 1000 }, reducedMotion: 'reduce' });

  test('a whole flow plays to the end', async ({ page }) => {
    await open(page, '#flow/client-credentials');
    await page.evaluate(() => { APP.speed = 8; });
    await page.locator('#btnPlay').click();
    await expect(page.locator('#btnFwd')).toBeDisabled({ timeout: 20000 });
    await expect.poll(() => page.evaluate(() => APP.player.finished), { timeout: 10000 }).toBe(true);
  });
});
