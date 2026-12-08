import { expect, test, type Page } from '@playwright/test';

async function login(page:Page, user='admin') {
  await page.goto('/');
  await page.getByLabel('Username').fill(user);
  await page.getByLabel('Password').fill(
    (user==='admin'?process.env.ADMIN_PASSWORD:process.env.DEMO_ANALYST_PASSWORD) ?? '',
  );
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();
}

test('administrator navigates telemetry, runs rules and investigates',async({page})=>{
  await login(page);
  await expect(page.getByText('Total security events',{exact:true})).toBeVisible();
  await page.getByRole('button',{name:'Log Sources',exact:true}).click();
  await page.getByRole('combobox',{name:'Log source',exact:true}).selectOption({label:'Demo Identity Gateway'});
  await page.getByRole('combobox',{name:'Format',exact:true}).selectOption('csv');
  await page.getByLabel('Local file').setInputFiles({
    name:'synthetic.csv',mimeType:'text/csv',
    buffer:Buffer.from(`timestamp,kind,ip\n${new Date().toISOString()},auth_failure,192.0.2.83\n`),
  });
  page.once('dialog',d=>d.accept());
  await page.getByRole('button',{name:'Import',exact:true}).click();
  await expect(page.getByText('Inserted 1 · Duplicates 0 · Malformed 0')).toBeVisible();

  await page.getByRole('button',{name:'Security Events',exact:true}).click();
  await page.getByLabel('Search records').fill('192.0.2.83');
  await expect(page.getByRole('cell',{name:'192.0.2.83',exact:true}).first()).toBeVisible();
  await page.getByRole('button',{name:'Detection Rules',exact:true}).click();
  await page.getByRole('button',{name:'Create rule',exact:true}).click();
  const ruleName='Browser fixture '+Date.now();
  await page.getByLabel('Name',{exact:true}).fill(ruleName);
  await page.getByLabel('Description',{exact:true}).fill('Synthetic workflow fixture');
  await page.getByLabel('Enabled',{exact:true}).uncheck();
  await page.getByRole('button',{name:'Save rule',exact:true}).click();
  await expect(page.getByRole('cell',{name:ruleName})).toBeVisible();
  page.once('dialog',d=>d.accept());
  await page.getByRole('button',{name:'Run detection',exact:true}).click();
  await expect(page.getByText('Detection run complete',{exact:true})).toBeVisible();

  await page.getByRole('button',{name:'Alerts',exact:true}).click();
  await page.getByRole('button',{name:/Open record/}).first().click();
  await expect(page.getByRole('heading',{name:'Evidence',exact:true})).toBeVisible();
  await page.getByRole('button',{name:'Incidents',exact:true}).click();
  await page.getByRole('button',{name:'Create incident',exact:true}).click();
  const incidentName='Browser investigation '+Date.now();
  await page.getByLabel('Title',{exact:true}).fill(incidentName);
  await page.getByLabel('Description',{exact:true}).fill('Synthetic incident lifecycle exercise');
  await page.getByRole('button',{name:'Save incident',exact:true}).click();
  const row=page.getByRole('row').filter({hasText:incidentName});
  const incidentId=await row.getByRole('cell').first().textContent();
  await row.getByRole('button',{name:/Open record/}).click();
  await page.getByRole('combobox',{name:'Next status',exact:true}).selectOption('Triage');
  page.once('dialog',d=>d.accept());
  await page.getByRole('button',{name:'Save investigation',exact:true}).click();
  await expect(page.getByText('Investigation saved',{exact:true})).toBeVisible();

  await page.getByRole('button',{name:'View incident report',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Executive summary'})).toBeVisible();
  await expect(page.getByRole('heading',{name:'Analyst notes'})).toBeVisible();
  await expect(page.getByRole('button',{name:'Print incident report'})).toBeVisible();
  await page.getByRole('button',{name:'Back to investigation'}).click();

  await page.getByRole('button',{name:'AI Security Assistant',exact:true}).click();
  await page.getByLabel('Record ID').fill(incidentId ?? '');
  await page.getByRole('button',{name:'Analyze',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Simulated AI response.'})).toBeVisible();
  await page.reload();
  await page.getByRole('button',{name:'AI Security Assistant',exact:true}).click();
  await page.getByLabel('Record ID').fill(incidentId ?? '');
  await page.getByRole('button',{name:'Load conversation',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Simulated AI response.'})).toBeVisible();
  await page.getByRole('button',{name:'Reports',exact:true}).click();
  await page.getByRole('button',{name:'Generate report',exact:true}).click();
  const download=page.waitForEvent('download');
  await page.getByRole('link',{name:'Download CSV'}).click();
  expect((await download).suggestedFilename()).toBe('overview.csv');
});

test('analyst sees mobile navigation and server enforces access',async({page})=>{
  await page.setViewportSize({width:390,height:844});
  await login(page,'analyst1');
  await page.getByRole('button',{name:'Open navigation'}).click();
  await expect(page.getByRole('navigation',{name:'Workspace'})).toBeVisible();
  await page.getByRole('button',{name:'Light appearance'}).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme','light');
  await page.getByRole('button',{name:'Dark appearance'}).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme','dark');
  await expect(page.getByRole('button',{name:'Detection Rules',exact:true})).toHaveCount(0);
  expect((await page.request.get('/api/rules')).status()).toBe(403);
  await page.getByRole('button',{name:'Security Events',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Security Events',exact:true})).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(390);
});
