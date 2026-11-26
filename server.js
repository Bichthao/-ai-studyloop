'use strict';
require('dotenv').config();
const express=require('express');
const helmet=require('helmet');
const rateLimit=require('express-rate-limit');
const {Pool}=require('pg');
const crypto=require('crypto');
const fs=require('fs');
const path=require('path');
const app=express();
const production=process.env.NODE_ENV==='production';
if(!process.env.DATABASE_URL)throw Error('DATABASE_URL is required');
if(production&&!process.env.APP_ORIGIN)throw Error('APP_ORIGIN is required in production');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'true'
    ? {
        ca: fs.readFileSync(
          path.join(__dirname, 'prod-ca-2021.crt'),
          'utf8'
        ),
        rejectUnauthorized: true
      }
    : undefined,
  max: 8,
  connectionTimeoutMillis: 10000
});

app.set('trust proxy',1);
app.disable('x-powered-by');
app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'"],styleSrc:["'self'","'unsafe-inline'"],imgSrc:["'self'","data:"],connectSrc:["'self'"],objectSrc:["'none'"],frameAncestors:["'none'"]}}}));
app.use(express.json({limit:'24kb'}));
app.use('/api',rateLimit({windowMs:15*60*1000,limit:180,standardHeaders:'draft-7',legacyHeaders:false}));
app.use('/api/auth',rateLimit({windowMs:15*60*1000,limit:20,standardHeaders:'draft-7',legacyHeaders:false}));
app.use((req,res,next)=>{if(['POST','PATCH','PUT','DELETE'].includes(req.method)&&req.path.startsWith('/api/')){const origin=req.get('origin');if(production&&origin!==process.env.APP_ORIGIN)return res.status(403).json({error:'Origin not allowed'});}next()});
const questions=[
{id:'q1',topic:'Kiểm soát nhiễm khuẩn',text:'Sau khi tiếp xúc môi trường xung quanh người bệnh, điều dưỡng cần làm gì?',options:['Chỉ thay găng tay','Vệ sinh tay theo hướng dẫn','Không cần thực hiện gì','Chỉ lau tay bằng khăn'],answer:1,explanation:'Vệ sinh tay sau tiếp xúc môi trường xung quanh người bệnh là một trong 5 thời điểm vệ sinh tay của WHO.'},
{id:'q2',topic:'Kiểm soát nhiễm khuẩn',text:'Phòng ngừa lây nhiễm qua tiếp xúc bao gồm biện pháp nào?',options:['Dùng chung găng tay','Bỏ qua vệ sinh bề mặt','Vệ sinh tay và dùng phương tiện phòng hộ phù hợp','Chỉ đeo khẩu trang vải'],answer:2,explanation:'Vệ sinh tay, phương tiện phòng hộ và vệ sinh môi trường là các biện pháp quan trọng.'},
{id:'q3',topic:'Dược lý điều dưỡng',text:'Trước khi cho người bệnh dùng thuốc, cần xác minh điều nào?',options:['Chỉ số giường','Danh tính người bệnh và y lệnh','Chỉ tên thương mại','Chỉ giờ uống thuốc'],answer:1,explanation:'Cần xác minh danh tính, y lệnh và nguyên tắc an toàn sử dụng thuốc.'},
{id:'q4',topic:'Dược lý điều dưỡng',text:'Khi phát hiện sai sót dùng thuốc, ưu tiên đầu tiên là gì?',options:['Che giấu sai sót','Chờ hết ca','Đánh giá an toàn người bệnh và báo cáo theo quy trình','Tự ý sửa hồ sơ'],answer:2,explanation:'Ưu tiên an toàn người bệnh và báo cáo kịp thời theo quy trình của cơ sở.'},
{id:'q5',topic:'Chăm sóc người bệnh',text:'Để hạn chế nguy cơ té ngã, điều dưỡng nên làm gì?',options:['Đánh giá nguy cơ và hướng dẫn phù hợp','Để vật dụng ngoài tầm với','Tắt đèn ban đêm','Để người chóng mặt tự đi lại'],answer:0,explanation:'Đánh giá nguy cơ và triển khai biện pháp phòng ngừa phù hợp.'},
{id:'q6',topic:'Dấu hiệu sinh tồn',text:'Khi đo huyết áp, yếu tố nào quan trọng?',options:['Đo qua áo dày','Dùng băng quấn bất kỳ','Đo khi đang vận động','Chọn kích thước băng quấn phù hợp'],answer:3,explanation:'Kích thước băng quấn phù hợp góp phần đảm bảo độ chính xác.'}
];
const fail=(status,error)=>Object.assign(new Error(error),{status});
const hashToken=t=>crypto.createHash('sha256').update(t).digest('hex');
const hashPassword=p=>{const salt=crypto.randomBytes(16).toString('hex');return salt+':'+crypto.scryptSync(p,salt,64).toString('hex')};
const verifyPassword=(p,h)=>{const [salt,digest]=(h||'').split(':');if(!salt||!digest||digest.length!==128)return false;const candidate=crypto.scryptSync(p,salt,64);return crypto.timingSafeEqual(candidate,Buffer.from(digest,'hex'))};
function cookies(req){return Object.fromEntries((req.headers.cookie||'').split(';').map(v=>v.trim().split(/=(.*)/s).slice(0,2)).filter(v=>v.length===2))}
async function auth(req,res,next){try{const token=cookies(req).sl_session;if(!token||!(/^[a-f0-9]{64}$/).test(token))throw fail(401,'Please sign in');const {rows}=await pool.query('SELECT u.id,u.name,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now()',[hashToken(token)]);if(!rows.length)throw fail(401,'Session expired');req.user=rows[0];next()}catch(e){next(e)}}
function teacher(req,res,next){return req.user.role==='teacher'?next():next(fail(403,'Teacher permission required'))}
function cookie(res,token,maxAge){res.cookie('sl_session',token,{httpOnly:true,secure:production,sameSite:'strict',path:'/',maxAge})}
async function issueSession(res,user){const token=crypto.randomBytes(32).toString('hex');const days=Math.min(14,Math.max(1,Number(process.env.SESSION_DAYS)||7));await pool.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+($3 || ' days')::interval)",[hashToken(token),user.id,String(days)]);cookie(res,token,days*86400000)}
function planFor(stats){const priority=[...stats].sort((a,b)=>a.percent-b.percent)[0]?.topic||'Điều dưỡng cơ bản';return {priority,days:[{day:1,title:'Ôn tập nền tảng',tasks:[`Ôn lại bài giảng: ${priority}`,'Ghi chú 5 nguyên tắc quan trọng','Tham khảo tài liệu đã được giảng viên phê duyệt']},{day:2,title:'Luyện tập vận dụng',tasks:[`Giải câu hỏi tình huống về ${priority}`,'Giải thích các câu trả lời sai','Trao đổi nội dung chưa rõ với giảng viên']},{day:3,title:'Đánh giá lại',tasks:['Làm bài kiểm tra lại','So sánh tỷ lệ đúng theo chủ đề','Ghi nhận phần cần tiếp tục ôn']}],note:'Đề xuất phục vụ học tập, phải được giảng viên kiểm duyệt; không phải chỉ dẫn điều trị.'}}
function validPlan(p){return p&&typeof p.priority==='string'&&p.priority.length<=160&&typeof p.note==='string'&&p.note.length<=600&&Array.isArray(p.days)&&p.days.length===3&&p.days.every((d,i)=>d.day===i+1&&typeof d.title==='string'&&d.title.length<=120&&Array.isArray(d.tasks)&&d.tasks.length>=1&&d.tasks.length<=6&&d.tasks.every(t=>typeof t==='string'&&t.length<=250))}
async function aiAnalyze(stats,wrong){if(!process.env.OPENAI_API_KEY)return {mode:'rules',plan:planFor(stats)};try{const response=await fetch('https://api.openai.com/v1/chat/completions',{method:'POST',headers:{Authorization:'Bearer '+process.env.OPENAI_API_KEY,'Content-Type':'application/json'},signal:AbortSignal.timeout(18000),body:JSON.stringify({model:process.env.OPENAI_MODEL||'gpt-4.1-mini',temperature:0.2,response_format:{type:'json_object'},messages:[{role:'system',content:'Bạn là trợ lý giáo dục điều dưỡng. Dữ liệu điểm là bất biến. Chỉ trả JSON với priority, days gồm 3 phần tử {day,title,tasks}, note. Không đưa chỉ định điều trị hoặc tự tạo tài liệu. Không suy đoán thông tin cá nhân.'},{role:'user',content:JSON.stringify({stats,wrong:wrong.map(w=>({topic:w.topic,question:w.question,explanation:w.explanation}))})}]})});if(!response.ok)throw Error('AI service error: '+response.status);const data=await response.json();const plan=JSON.parse(data.choices?.[0]?.message?.content||'null');if(!validPlan(plan))throw Error('Invalid plan schema');return {mode:'openai',plan}}catch(e){console.error('AI fallback:',e.message);return {mode:'rules-fallback',plan:planFor(stats)}}}
async function webhook(event){if(!process.env.N8N_WEBHOOK_URL)return;try{const url=new URL(process.env.N8N_WEBHOOK_URL);if(url.protocol!=='https:')throw Error('HTTPS required');const r=await fetch(url,{method:'POST',signal:AbortSignal.timeout(6000),headers:{'Content-Type':'application/json','X-StudyLoop-Secret':process.env.N8N_WEBHOOK_SECRET||''},body:JSON.stringify(event)});if(!r.ok)console.error('n8n returned',r.status)}catch(e){console.error('n8n delivery failed',e.message)}}
const wrap=fn=>(req,res,next)=>Promise.resolve(fn(req,res,next)).catch(next);
app.get('/api/health',wrap(async(req,res)=>{await pool.query('SELECT 1');res.json({ok:true,aiConfigured:!!process.env.OPENAI_API_KEY,n8nConfigured:!!process.env.N8N_WEBHOOK_URL})}));
app.post('/api/auth/register',wrap(async(req,res)=>{const {name,email,password}=req.body||{};if(typeof name!=='string'||name.trim().length<2||name.length>120||typeof email!=='string'||!(/^[^\s@]+@[^\s@]+\.[^\s@]+$/).test(email)||email.length>254||typeof password!=='string'||password.length<12||password.length>128)throw fail(400,'Use a valid name, email and password (12-128 characters)');const id=crypto.randomUUID();try{await pool.query("INSERT INTO users(id,name,email,password_hash,role) VALUES($1,$2,$3,$4,'student')",[id,name.trim(),email.toLowerCase().trim(),hashPassword(password)])}catch(e){if(e.code==='23505')throw fail(409,'Email already registered');throw e}const user={id,name:name.trim(),email:email.toLowerCase().trim(),role:'student'};await issueSession(res,user);res.status(201).json({user})}));
app.post('/api/auth/login',wrap(async(req,res)=>{const {email,password}=req.body||{};if(typeof email!=='string'||typeof password!=='string'||email.length>254||password.length>128)throw fail(400,'Invalid credentials');const {rows}=await pool.query('SELECT * FROM users WHERE email=$1',[email.toLowerCase().trim()]);if(!rows.length||!verifyPassword(password,rows[0].password_hash))throw fail(401,'Invalid credentials');const {password_hash,...user}=rows[0];await issueSession(res,user);res.json({user})}));
app.post('/api/auth/logout',auth,wrap(async(req,res)=>{await pool.query('DELETE FROM sessions WHERE token_hash=$1',[hashToken(cookies(req).sl_session)]);res.clearCookie('sl_session',{httpOnly:true,secure:production,sameSite:'strict',path:'/'});res.json({ok:true})}));
app.get('/api/auth/me',auth,(req,res)=>res.json({user:req.user}));
app.get('/api/users',auth,teacher,wrap(async(req,res)=>{const {rows}=await pool.query('SELECT id,name,email,role FROM users ORDER BY created_at DESC LIMIT 500');res.json(rows)}));
app.get('/api/questions',auth,(req,res)=>res.json(questions.map(({answer,explanation,...q})=>q)));
function formatReport(r,role){const item={id:r.id,userId:r.user_id,createdAt:r.created_at,correct:r.correct,total:r.total,percent:r.percent,stats:r.stats,status:r.status,teacherNote:r.teacher_note,approvedAt:r.approved_at,analysisMode:r.analysis_mode};if(role==='teacher'||r.status==='approved'){item.plan=r.plan;item.wrong=r.wrong}else{item.plan=null;item.wrong=[]}return item}
app.get('/api/reports',auth,wrap(async(req,res)=>{const {rows}=req.user.role==='teacher'?await pool.query('SELECT * FROM reports ORDER BY created_at DESC LIMIT 500'):await pool.query('SELECT * FROM reports WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100',[req.user.id]);res.json(rows.map(r=>formatReport(r,req.user.role)))}));
app.post('/api/submit',auth,wrap(async(req,res)=>{if(req.user.role!=='student')throw fail(403,'Student permission required');const answers=req.body?.answers;if(!answers||typeof answers!=='object'||Array.isArray(answers)||Object.keys(answers).length!==questions.length||questions.some(q=>!Number.isInteger(answers[q.id])||answers[q.id]<0||answers[q.id]>=q.options.length))throw fail(400,'Answer every question');const stats=[...new Set(questions.map(q=>q.topic))].map(topic=>{const qs=questions.filter(q=>q.topic===topic),correct=qs.filter(q=>answers[q.id]===q.answer).length;return {topic,correct,total:qs.length,percent:Math.round(correct/qs.length*100)}});const wrong=questions.filter(q=>answers[q.id]!==q.answer).map(q=>({id:q.id,topic:q.topic,question:q.text,selected:q.options[answers[q.id]],correctAnswer:q.options[q.answer],explanation:q.explanation}));const correct=questions.length-wrong.length;const analysis=await aiAnalyze(stats,wrong);const id=crypto.randomUUID();const client=await pool.connect();try{await client.query('BEGIN');await client.query('INSERT INTO reports(id,user_id,correct,total,percent,stats,wrong,plan,analysis_mode) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',[id,req.user.id,correct,questions.length,Math.round(correct/questions.length*100),JSON.stringify(stats),JSON.stringify(wrong),JSON.stringify(analysis.plan),analysis.mode]);await client.query('INSERT INTO attempts(id,user_id,answers) VALUES($1,$2,$3)',[id,req.user.id,JSON.stringify(answers)]);await client.query('COMMIT')}catch(e){await client.query('ROLLBACK');throw e}finally{client.release()}void webhook({event:'report.created',reportId:id,status:'pending'});res.status(201).json({id,status:'pending',correct,total:questions.length,percent:Math.round(correct/questions.length*100),stats,plan:null,wrong:[]})}));
app.patch('/api/reports/:id',auth,teacher,wrap(async(req,res)=>{const {status,teacherNote}=req.body||{};if(!['approved','revision_requested'].includes(status)||typeof teacherNote!=='string'||teacherNote.length>2000)throw fail(400,'Invalid review');if(!(/^[a-f0-9-]{36}$/i).test(req.params.id))throw fail(400,'Invalid report ID');const client=await pool.connect();let row;try{await client.query('BEGIN');const result=await client.query("UPDATE reports SET status=$1,teacher_note=$2,approved_at=CASE WHEN $1='approved' THEN now() ELSE NULL END WHERE id=$3 RETURNING *",[status,teacherNote,req.params.id]);if(!result.rowCount)throw fail(404,'Report not found');row=result.rows[0];await client.query('INSERT INTO audit_events(actor_id,action,resource_id) VALUES($1,$2,$3)',[req.user.id,'report.'+status,row.id]);await client.query('COMMIT')}catch(e){await client.query('ROLLBACK');throw e}finally{client.release()}void webhook({event:'report.reviewed',reportId:row.id,status:row.status});res.json(formatReport(row,'teacher'))}));
app.use(express.static(path.join(__dirname,'public'),{index:'index.html',dotfiles:'deny',maxAge:production?'1h':0}));
app.use((err,req,res,next)=>{if(err.status)return res.status(err.status).json({error:err.message});console.error('Request error:',err);res.status(500).json({error:'Internal server error'})});
async function start(){await pool.query(fs.readFileSync(path.join(__dirname,'sql/schema.sql'),'utf8'));if(process.env.TEACHER_EMAIL&&process.env.TEACHER_PASSWORD){if(process.env.TEACHER_PASSWORD.length<16)throw Error('TEACHER_PASSWORD must have 16+ characters');await pool.query("INSERT INTO users(id,name,email,password_hash,role) VALUES($1,$2,$3,$4,'teacher') ON CONFLICT(email) DO NOTHING",[crypto.randomUUID(),process.env.TEACHER_NAME||'Giảng viên',process.env.TEACHER_EMAIL.toLowerCase().trim(),hashPassword(process.env.TEACHER_PASSWORD)])}app.listen(process.env.PORT||3000,'0.0.0.0',()=>console.log('StudyLoop server ready'))}
if(require.main===module)start().catch(e=>{console.error('Startup failed:',e.message);process.exit(1)});
module.exports={app,questions,validPlan};
