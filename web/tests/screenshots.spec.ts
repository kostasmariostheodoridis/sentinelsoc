import { mkdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { expect, test } from '@playwright/test';

test('capture the isolated synthetic portfolio fixture', async ({page, baseURL})=>{
  test.skip(process.env.CAPTURE_SYNTHETIC_SCREENSHOTS !== 'yes','Explicit capture opt-in required');
  test.setTimeout(90000);
  if (baseURL !== 'http://localhost:18476') throw new Error('Use the isolated synthetic capture instance');
  const output=resolve('../docs/screenshots');
  await mkdir(output,{recursive:true});
  await page.setViewportSize({width:1440,height:900});
  const capture=async(name:string)=>{
    await page.mouse.move(1,1);
    await page.screenshot({path:resolve(output,name+'.png'),animations:'disabled'});
  };
  const go=async(name:string)=>{
    const menu=page.getByRole('button',{name:'Open navigation'});
    if(await menu.isVisible())await menu.click();
    await page.getByRole('button',{name,exact:true}).click();
    await expect(page.getByRole('heading',{name,exact:true})).toBeVisible();
  };

  await page.goto('/');
  await expect(page.getByRole('heading',{name:'Sign in'})).toBeVisible();
  await capture('login');
  await page.getByLabel('Username').fill('admin');
  await page.getByLabel('Password').fill(process.env.ADMIN_PASSWORD ?? '');
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();
  await expect(page.getByText('Total security events',{exact:true})).toBeVisible();
  await capture('security-overview');

  await go('Security Events');
  await expect(page.getByRole('cell').first()).toBeVisible();
  await capture('security-events');

  await go('Log Sources');
  await expect(page.getByRole('cell',{name:'Demo Identity Gateway'})).toBeVisible();
  await capture('log-sources');
  await page.getByRole('combobox',{name:'Log source',exact:true}).selectOption({label:'Demo Identity Gateway'});
  await page.getByRole('combobox',{name:'Format',exact:true}).selectOption('csv');
  await capture('log-import');

  await go('Alerts');
  await expect(page.getByRole('button',{name:/Open record/}).first()).toBeVisible();
  await capture('alerts');
  await page.getByRole('button',{name:/Open record/}).first().click();
  await expect(page.getByRole('heading',{name:'Evidence',exact:true})).toBeVisible();
  await capture('alert-investigation');

  await go('Incidents');
  const list=page.getByRole('row').filter({hasText:'Increase in event frequency review'});
  await expect(list.first()).toBeVisible();
  await capture('incidents');
  const incident=await list.first().getByRole('cell').first().textContent();
  await list.first().getByRole('button',{name:/Open record/}).click();
  await expect(page.getByRole('heading',{name:'Related alerts',exact:true})).toBeVisible();
  await capture('incident-details');
  await page.getByRole('heading',{name:'Investigation timeline',exact:true}).scrollIntoViewIfNeeded();
  await capture('incident-timeline');
  await page.getByRole('button',{name:'View incident report'}).click();
  await expect(page.getByRole('heading',{name:'Executive summary'})).toBeVisible();
  await page.evaluate(()=>window.scrollTo(0,0));
  await capture('incident-report');

  await go('Detection Rules');
  await expect(page.getByRole('cell',{name:'Success after repeated failures'})).toBeVisible();
  await capture('detection-rules');

  await go('AI Security Assistant');
  await page.getByLabel('Record ID').fill(incident ?? '');
  await page.getByRole('button',{name:'Analyze',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Simulated AI response.'}).first()).toBeVisible();
  await page.getByRole('button',{name:'Dismiss notification'}).click();
  await capture('ai-security-assistant');

  await go('Audit Log');
  await expect(page.getByRole('cell').first()).toBeVisible();
  await capture('audit-log');

  await go('Settings');
  await expect(page.getByRole('button',{name:'Revoke sessions'}).first()).toBeVisible();
  await capture('settings');

  await go('Overview');
  await page.getByRole('button',{name:'Light appearance'}).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme','light');
  await expect(page.getByText('Total security events',{exact:true})).toBeVisible();
  await capture('light-mode-dashboard');
  await page.getByRole('button',{name:'Dark appearance'}).click();

  await page.setViewportSize({width:390,height:844});
  await capture('mobile-dashboard');
  await go('Incidents');
  await expect(page.getByRole('cell').first()).toBeVisible();
  await capture('mobile-incidents');
});
