require('dotenv').config();
const express = require('express');
const session = require('express-session');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { google } = require('googleapis');
const pdfParse = require('pdf-parse');

const app = express();
const PORT = Number(process.env.PORT || 8787);
const ROOT = __dirname;
const DATA_DIR = process.env.DATA_DIR || ROOT;
fs.mkdirSync(DATA_DIR, { recursive: true });
const TOKEN_FILE = path.join(DATA_DIR, '.nova-google-token.enc');
const keyText = process.env.GOOGLE_TOKEN_ENCRYPTION_KEY || '';
const sessionSecret = process.env.SESSION_SECRET || '';
if(sessionSecret.length < 32) console.warn('WARNING: Set SESSION_SECRET to a random secret of at least 32 characters.');
if (keyText.length < 32) console.warn('WARNING: Set GOOGLE_TOKEN_ENCRYPTION_KEY to a random secret of at least 32 characters.');
const encryptionKey = crypto.createHash('sha256').update(keyText).digest();
const pendingStates = new Map();
let tokenCache = null;

app.use(express.json({limit:'1mb'}));
app.use(session({
  name:'nova.sid', secret:sessionSecret || 'temporary-invalid-secret-do-not-use',
  resave:false, saveUninitialized:false,
  cookie:{httpOnly:true,sameSite:'lax',secure:process.env.NODE_ENV==='production',maxAge:24*60*60*1000}
}));
app.use(express.static(ROOT));

function encrypt(data){
  const iv=crypto.randomBytes(12), cipher=crypto.createCipheriv('aes-256-gcm',encryptionKey,iv);
  const body=Buffer.concat([cipher.update(JSON.stringify(data),'utf8'),cipher.final()]);
  return Buffer.concat([iv,cipher.getAuthTag(),body]).toString('base64');
}
function decrypt(raw){
  const b=Buffer.from(raw,'base64'),iv=b.subarray(0,12),tag=b.subarray(12,28),body=b.subarray(28);
  const decipher=crypto.createDecipheriv('aes-256-gcm',encryptionKey,iv);decipher.setAuthTag(tag);
  return JSON.parse(Buffer.concat([decipher.update(body),decipher.final()]).toString('utf8'));
}
function loadTokens(){
  if(tokenCache)return tokenCache;
  try{if(fs.existsSync(TOKEN_FILE))tokenCache=decrypt(fs.readFileSync(TOKEN_FILE,'utf8'));}catch(e){console.error('Could not decrypt Google token file:',e.message);}
  return tokenCache;
}
function saveTokens(tokens){tokenCache=tokens;fs.writeFileSync(TOKEN_FILE,encrypt(tokens),{mode:0o600});}
function oauthClient(){
  const {GOOGLE_CLIENT_ID,GOOGLE_CLIENT_SECRET,GOOGLE_REDIRECT_URI}=process.env;
  if(!GOOGLE_CLIENT_ID||!GOOGLE_CLIENT_SECRET||!GOOGLE_REDIRECT_URI)throw new Error('Google OAuth is not configured. Add GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI to .env');
  return new google.auth.OAuth2(GOOGLE_CLIENT_ID,GOOGLE_CLIENT_SECRET,GOOGLE_REDIRECT_URI);
}
async function authorizedClient(){
  const tokens=loadTokens();if(!tokens)throw new Error('Google Drive is not connected');
  const client=oauthClient();client.setCredentials(tokens);
  client.on('tokens',fresh=>{const merged={...tokens,...fresh};saveTokens(merged)});
  // Refresh if needed; googleapis handles refresh_token automatically.
  await client.getAccessToken();
  return client;
}

app.get('/api/google/status',async(req,res)=>{
  const tokens=loadTokens();if(!tokens)return res.json({connected:false});
  try{const auth=await authorizedClient();const oauth2=google.oauth2({version:'v2',auth});const me=await oauth2.userinfo.get();res.json({connected:true,email:me.data.email||null})}
  catch(e){res.json({connected:false,error:e.message})}
});
app.get('/api/google/auth',(req,res)=>{
  try{
    const client=oauthClient(),state=crypto.randomBytes(24).toString('hex');pendingStates.set(state,Date.now());
    for(const [k,v] of pendingStates)if(Date.now()-v>10*60*1000)pendingStates.delete(k);
    const url=client.generateAuthUrl({access_type:'offline',prompt:'consent',include_granted_scopes:true,scope:['https://www.googleapis.com/auth/drive.readonly','openid','email'],state});
    res.redirect(url);
  }catch(e){res.status(500).send('Google OAuth setup error: '+e.message)}
});
app.get('/api/google/callback',async(req,res)=>{
  const {code,state,error}=req.query;
  if(error)return res.status(400).send('Google authorization was not completed: '+String(error));
  if(!state||!pendingStates.has(String(state)))return res.status(400).send('Invalid or expired OAuth state. Return to Nova and try again.');
  pendingStates.delete(String(state));
  try{const client=oauthClient();const {tokens}=await client.getToken(String(code));saveTokens(tokens);res.redirect('/?google=connected')}
  catch(e){res.status(500).send('Could not finish Google authorization: '+e.message)}
});
app.get('/api/google/files',async(req,res)=>{
  try{
    const auth=await authorizedClient(),drive=google.drive({version:'v3',auth});
    const q="trashed = false and (mimeType = 'application/vnd.google-apps.document' or mimeType = 'application/vnd.google-apps.spreadsheet' or mimeType = 'application/vnd.google-apps.presentation' or mimeType = 'application/pdf' or mimeType = 'text/plain' or mimeType = 'text/markdown')";
    const r=await drive.files.list({q,pageSize:100,orderBy:'modifiedTime desc',fields:'files(id,name,mimeType,modifiedTime,webViewLink,size)' });
    res.json({files:r.data.files||[]});
  }catch(e){res.status(400).json({error:e.message})}
});
app.get('/api/google/read/:id',async(req,res)=>{
  try{
    const auth=await authorizedClient(),drive=google.drive({version:'v3',auth});
    const meta=await drive.files.get({fileId:req.params.id,fields:'id,name,mimeType'}),f=meta.data;
    let text='';
    if(f.mimeType==='application/vnd.google-apps.document'){
      const r=await drive.files.export({fileId:f.id,mimeType:'text/plain'},{responseType:'arraybuffer'});text=Buffer.from(r.data).toString('utf8');
    }else if(f.mimeType==='application/vnd.google-apps.spreadsheet'){
      const r=await drive.files.export({fileId:f.id,mimeType:'text/csv'},{responseType:'arraybuffer'});text=Buffer.from(r.data).toString('utf8');
    }else if(f.mimeType==='application/vnd.google-apps.presentation'){
      const r=await drive.files.export({fileId:f.id,mimeType:'application/pdf'},{responseType:'arraybuffer'});const parsed=await pdfParse(Buffer.from(r.data));text=parsed.text;
    }else if(f.mimeType==='application/pdf'){
      const r=await drive.files.get({fileId:f.id,alt:'media'},{responseType:'arraybuffer'});const parsed=await pdfParse(Buffer.from(r.data));text=parsed.text;
    }else{
      const r=await drive.files.get({fileId:f.id,alt:'media'},{responseType:'arraybuffer'});text=Buffer.from(r.data).toString('utf8');
    }
    res.json({id:f.id,name:f.name,text:text.slice(0,500000)});
  }catch(e){res.status(400).json({error:e.message})}
});
app.post('/api/google/disconnect',(req,res)=>{
  try{if(fs.existsSync(TOKEN_FILE))fs.unlinkSync(TOKEN_FILE);tokenCache=null;res.json({ok:true})}
  catch(e){res.status(500).json({error:e.message})}
});
app.get('/api/search',async(req,res)=>{
  const q=String(req.query.q||'').trim();if(!q)return res.status(400).json({error:'Missing q'});
  const {GOOGLE_CSE_API_KEY,GOOGLE_CSE_CX}=process.env;
  if(!GOOGLE_CSE_API_KEY||!GOOGLE_CSE_CX)return res.status(503).json({error:'Google Programmable Search is not configured'});
  try{
    const url=new URL('https://www.googleapis.com/customsearch/v1');url.searchParams.set('key',GOOGLE_CSE_API_KEY);url.searchParams.set('cx',GOOGLE_CSE_CX);url.searchParams.set('q',q);url.searchParams.set('num','7');
    const r=await fetch(url);const j=await r.json();if(!r.ok)throw new Error(j.error?.message||'Google Search API error');
    res.json({results:(j.items||[]).map(x=>({title:x.title,url:x.link,text:x.snippet||'',date:x.pagemap?.metatags?.[0]?.['article:published_time']||''}))});
  }catch(e){res.status(502).json({error:e.message})}
});
app.get('/health',(req,res)=>res.json({ok:true,service:'Nova 3.1'}));
if(keyText.length < 32 || sessionSecret.length < 32){console.error('Set both GOOGLE_TOKEN_ENCRYPTION_KEY and SESSION_SECRET in .env (each at least 32 characters) before starting Nova.');process.exit(1);}
app.listen(PORT,()=>console.log(`Nova 3.1 running at http://localhost:${PORT}`));
