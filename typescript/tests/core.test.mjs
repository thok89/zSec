import test from 'node:test';
import assert from 'node:assert/strict';
import {displayName,uuidText,hasPermission,fileSizeAllowed,securityErrorCode,escapeHtmlText} from '../dist/index.js';
test('normalises labels only and rejects controls',()=>{assert.equal(displayName(' e\u0301 '),'é');assert.throws(()=>displayName('foo\u0000'));});
test('UUID and exact permission checks',()=>{assert.equal(uuidText('A0000000-0000-0000-0000-000000000000'),'a0000000-0000-0000-0000-000000000000');assert.throws(()=>uuidText('x'));assert.equal(hasPermission(['files:read'],'files:write'),false);});
test('size and safe error mapping',()=>{assert.equal(fileSizeAllowed({size:5},4),false);assert.equal(fileSizeAllowed({size:5},5),true);assert.equal(securityErrorCode({error:'forbidden'}),'forbidden');assert.equal(securityErrorCode({error:'secret raw server error'}),'unknown_error');});
test('escape HTML text',()=>assert.equal(escapeHtmlText('<x>'),'&lt;x&gt;'));
