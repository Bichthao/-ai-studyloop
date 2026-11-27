/**
 * AI StudyLoop - reference MVP backend (Node.js >= 18, no npm dependencies).
 * Rule-based scoring, AI-assisted draft, mandatory teacher approval.
 * For pilot use; replace JSON storage + demo accounts with managed DB/SSO before production.
 */
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');
// Optional local .env (no external dependency); deployment environment takes precedence.
const envPath=path.join(__dirname,'.env');
if(fs.existsSync(envPath))for(const line of fs.readFileSync(envPath,'utf8').split(/\r?\n/)){
  const match=line.match(/^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$/);
  if(!match||Object.prototype.hasOwnProperty.call(process.env,match[1]))continue;
  let value=match[2];if((value.startsWith('"')&&value.endsWith('"'))||(value.startsWith("'")&&value.endsWith("'")))value=value.slice(1,-1);
  process.env[match[1]]=value;
}
const PORT = parseInt(process.env.PORT || '4173', 10);
const HOST = process.env.HOST || '127.0.0.1';
const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'store.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const MAX_BODY = 250000;
const sessionMap = new Map();
const loginAttempts = new Map();
const dayMs = 86400000;

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const digest = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${digest}`;
}
function validPassword(pw, stored) {
  if (typeof pw !== 'string' || !stored) return false;
  const [salt, digest] = stored.split(':');
  if (!salt || !digest) return false;
  const expected = hashPassword(pw, salt).split(':')[1];
  return crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(digest, 'hex'));
}
const TOPICS = [
  { id: 'kiem-soat-nhiem-khuan', name: 'Kiểm soát nhiễm khuẩn', short: 'KSNK', critical: true, color: '#168b82' },
  { id: 'an-toan-nguoi-benh', name: 'An toàn người bệnh', short: 'An toàn', critical: true, color: '#e0a34b' },
  { id: 'dau-hieu-sinh-ton', name: 'Dấu hiệu sinh tồn', short: 'DHST', critical: false, color: '#627cce' },
  { id: 'giao-tiep-lam-sang', name: 'Giao tiếp lâm sàng', short: 'Giao tiếp', critical: false, color: '#b582bd' },
  { id: 'cap-cuu-co-ban', name: 'Cấp cứu cơ bản', short: 'Cấp cứu', critical: true, color: '#dc786d' },
  { id: 'cham-soc-co-ban', name: 'Chăm sóc cơ bản', short: 'Chăm sóc', critical: false, color: '#5d9db7' },
];
const QUIZ = {
  id: 'quiz-dieu-duong-01', title: 'Kiến thức Điều dưỡng nền tảng', code: 'DD-CS-01',
  description: 'Đánh giá 6 nhóm kiến thức: kiểm soát nhiễm khuẩn, an toàn, dấu hiệu sinh tồn, giao tiếp, cấp cứu và chăm sóc.',
  durationMinutes: 20, published: true,
  questions: [
    {id:'q1', topicId:TOPICS[0].id, text:'Trước khi tiếp xúc trực tiếp với người bệnh, hành động nào phù hợp nhất để phòng ngừa lây nhiễm?', options:[{id:'a',text:'Vệ sinh tay đúng quy trình'},{id:'b',text:'Chỉ đeo găng thay cho vệ sinh tay'},{id:'c',text:'Chỉ lau bề mặt bàn làm việc'},{id:'d',text:'Không cần thực hiện nếu tay nhìn sạch'}], correctId:'a', explanation:'Vệ sinh tay trước khi tiếp xúc người bệnh là một trong 5 thời điểm vệ sinh tay của WHO.'},
    {id:'q2', topicId:TOPICS[0].id, text:'Khi bàn tay nhìn thấy bẩn rõ ràng, nên ưu tiên cách vệ sinh nào?', options:[{id:'a',text:'Chỉ sử dụng dung dịch sát khuẩn tay nhanh'},{id:'b',text:'Rửa tay bằng xà phòng và nước'},{id:'c',text:'Chỉ đeo găng sạch'},{id:'d',text:'Lau bằng khăn giấy khô'}], correctId:'b', explanation:'Khi tay bẩn thấy rõ, rửa tay với xà phòng và nước là phù hợp.'},
    {id:'q3', topicId:TOPICS[1].id, text:'Trước khi cho người bệnh dùng thuốc, cách xác định danh tính phù hợp là gì?', options:[{id:'a',text:'Chỉ dựa vào số giường'},{id:'b',text:'Hỏi tên người nằm cùng phòng'},{id:'c',text:'Đối chiếu ít nhất hai thông tin định danh theo quy định'},{id:'d',text:'Chỉ nhìn khuôn mặt'}], correctId:'c', explanation:'Đối chiếu ít nhất hai yếu tố định danh theo quy định cơ sở; không dùng số giường làm định danh.'},
    {id:'q4', topicId:TOPICS[1].id, text:'Sau khi sử dụng kim tiêm dùng một lần, thực hành nào an toàn nhất?', options:[{id:'a',text:'Đậy lại nắp bằng hai tay'},{id:'b',text:'Để trên xe tiêm đến cuối ca'},{id:'c',text:'Bẻ cong kim rồi thải bỏ'},{id:'d',text:'Bỏ ngay vào hộp an toàn phù hợp, không đậy lại nắp thường quy'}], correctId:'d', explanation:'Vật sắc nhọn đã dùng cần được thải bỏ ngay vào dụng cụ chuyên dụng, tránh thao tác đậy lại nắp không cần thiết.'},
    {id:'q5', topicId:TOPICS[2].id, text:'Khoảng tần số mạch lúc nghỉ thường dùng để tham khảo ở người trưởng thành khỏe mạnh là bao nhiêu?', options:[{id:'a',text:'60–100 lần/phút'},{id:'b',text:'30–50 lần/phút'},{id:'c',text:'120–160 lần/phút'},{id:'d',text:'150–200 lần/phút'}], correctId:'a', explanation:'Tần số tim lúc nghỉ thường được tham khảo khoảng 60–100 lần/phút ở người trưởng thành.'},
    {id:'q6', topicId:TOPICS[2].id, text:'Yếu tố nào có thể làm kết quả đo SpO₂ bằng cảm biến ngón tay kém tin cậy?', options:[{id:'a',text:'Người bệnh ngồi yên'},{id:'b',text:'Đầu chi lạnh hoặc tưới máu ngoại vi kém'},{id:'c',text:'Cảm biến vừa kích thước'},{id:'d',text:'Đầu chi giữ ổn định'}], correctId:'b', explanation:'Tưới máu ngoại vi kém, cử động và nhiều yếu tố khác có thể ảnh hưởng kết quả SpO₂.'},
    {id:'q7', topicId:TOPICS[3].id, text:'Trong phương pháp bàn giao SBAR, chữ “S” đại diện cho nội dung nào?', options:[{id:'a',text:'Safety'},{id:'b',text:'Summary'},{id:'c',text:'Situation (Tình huống)'},{id:'d',text:'Support'}], correctId:'c', explanation:'SBAR gồm Situation, Background, Assessment, Recommendation.'},
    {id:'q8', topicId:TOPICS[3].id, text:'Khi người bệnh nói rằng họ chưa hiểu một hướng dẫn chăm sóc, điều dưỡng nên làm gì?', options:[{id:'a',text:'Yêu cầu người bệnh tự tìm hiểu'},{id:'b',text:'Lặp lại nguyên văn nhanh hơn'},{id:'c',text:'Bỏ qua vì đã giải thích một lần'},{id:'d',text:'Giải thích lại bằng ngôn ngữ dễ hiểu và kiểm tra mức độ hiểu'}], correctId:'d', explanation:'Sử dụng cách diễn đạt phù hợp và phương pháp kiểm tra lại sự hiểu biết (teach-back) khi thích hợp.'},
    {id:'q9', topicId:TOPICS[4].id, text:'Trong hồi sức tim phổi cơ bản ở người lớn, tần số ép tim được khuyến nghị thường là bao nhiêu?', options:[{id:'a',text:'100–120 lần/phút'},{id:'b',text:'40–60 lần/phút'},{id:'c',text:'140–180 lần/phút'},{id:'d',text:'20–30 lần/phút'}], correctId:'a', explanation:'Hướng dẫn BLS người lớn sử dụng tần số ép tim 100–120 lần/phút; cần học kỹ năng thực hành theo chuẩn đào tạo hiện hành.'},
    {id:'q10', topicId:TOPICS[4].id, text:'Khi phát hiện một người bất tỉnh và không thở bình thường, sau khi bảo đảm hiện trường an toàn, hành động ưu tiên phù hợp là gì?', options:[{id:'a',text:'Cho uống nước'},{id:'b',text:'Kích hoạt hỗ trợ cấp cứu và bắt đầu xử trí BLS phù hợp năng lực/đào tạo'},{id:'c',text:'Chờ tự tỉnh mà không tìm trợ giúp'},{id:'d',text:'Chỉ ghi hồ sơ sự việc'}], correctId:'b', explanation:'Cần kích hoạt hệ thống cấp cứu và thực hiện BLS theo huấn luyện, hướng dẫn hiện hành và quy trình của cơ sở.'},
    {id:'q11', topicId:TOPICS[5].id, text:'Biện pháp nào giúp giảm nguy cơ té ngã ở người bệnh có nguy cơ cao?', options:[{id:'a',text:'Để đồ dùng ngoài tầm với'},{id:'b',text:'Khuyến khích tự đi lại mà không đánh giá'},{id:'c',text:'Giữ nút gọi hỗ trợ trong tầm tay và trợ giúp di chuyển theo đánh giá'},{id:'d',text:'Không cần đánh giá nguy cơ'}], correctId:'c', explanation:'Biện pháp phòng ngừa té ngã cần dựa trên đánh giá nguy cơ và kế hoạch chăm sóc phù hợp.'},
    {id:'q12', topicId:TOPICS[5].id, text:'Trong phòng ngừa tổn thương do tì đè, biện pháp chăm sóc phù hợp là gì?', options:[{id:'a',text:'Không cần quan sát da nếu người bệnh không đau'},{id:'b',text:'Duy trì một tư thế liên tục'},{id:'c',text:'Chỉ sử dụng kem dưỡng da thay cho đánh giá'},{id:'d',text:'Đánh giá nguy cơ, kiểm tra da và điều chỉnh tư thế phù hợp'}], correctId:'d', explanation:'Đánh giá nguy cơ, chăm sóc da và thay đổi tư thế cá thể hóa là các thành tố quan trọng của dự phòng.'}
  ]
};
const RESOURCES = [
  {id:'r1',topicId:TOPICS[0].id,title:'5 thời điểm vệ sinh tay',type:'Tài liệu PDF',minutes:15,approved:true,description:'Tổng quan chỉ định vệ sinh tay và lựa chọn phương pháp.'},
  {id:'r2',topicId:TOPICS[0].id,title:'Checklist vệ sinh tay và sử dụng găng',type:'Checklist',minutes:10,approved:true,description:'Bảng tự kiểm tra quy trình trong thực hành.'},
  {id:'r3',topicId:TOPICS[1].id,title:'An toàn dùng thuốc và định danh',type:'Bài đọc',minutes:20,approved:true,description:'Định danh hai yếu tố và phòng ngừa sai sót.'},
  {id:'r4',topicId:TOPICS[1].id,title:'Xử lý vật sắc nhọn sau sử dụng',type:'Checklist',minutes:10,approved:true,description:'Quy trình xử lý kim tiêm an toàn.'},
  {id:'r5',topicId:TOPICS[2].id,title:'Theo dõi dấu hiệu sinh tồn',type:'Tài liệu PDF',minutes:20,approved:true,description:'Đo, ghi nhận và nhận diện giới hạn của chỉ số.'},
  {id:'r6',topicId:TOPICS[3].id,title:'Giao tiếp và bàn giao SBAR',type:'Bài đọc',minutes:15,approved:true,description:'Cấu trúc SBAR, teach-back và tình huống luyện tập.'},
  {id:'r7',topicId:TOPICS[4].id,title:'BLS người lớn – tổng quan lý thuyết',type:'Bài đọc',minutes:25,approved:true,description:'Ôn các nguyên tắc, không thay thế đào tạo thực hành có giám sát.'},
  {id:'r8',topicId:TOPICS[5].id,title:'Dự phòng té ngã và tổn thương tì đè',type:'Tài liệu PDF',minutes:20,approved:true,description:'Các nguyên tắc đánh giá nguy cơ và chăm sóc.'}
];
const STUDY_ACTIONS = {
  [TOPICS[0].id]: 'Đọc chỉ định vệ sinh tay, lập bảng so sánh vệ sinh tay thường quy và sát khuẩn tay nhanh; làm lại các câu sai.',
  [TOPICS[1].id]: 'Ôn các bước định danh người bệnh và xử lý vật sắc nhọn; tự kiểm tra bằng checklist tình huống.',
  [TOPICS[2].id]: 'Ôn quy trình đo dấu hiệu sinh tồn và các yếu tố gây sai số, sau đó giải thích lại bằng lời của mình.',
  [TOPICS[3].id]: 'Luyện bàn giao một tình huống ngắn theo SBAR, dùng teach-back để kiểm tra hiểu biết.',
  [TOPICS[4].id]: 'Ôn thuật toán BLS cơ bản trên học liệu chuẩn; thực hành chỉ trong buổi có giám sát theo chương trình.',
  [TOPICS[5].id]: 'Xem bảng đánh giá nguy cơ té ngã, tổn thương tì đè và áp dụng vào tình huống giả định.'
};
function createSeed() {
  const users = [
    {id:'u1',name:'Nguyễn Minh Anh',email:'sinhvien@studyloop.vn',role:'student',studentCode:'DD240128',className:'Điều dưỡng K24A',passwordHash:hashPassword('StudyLoop123!')},
    {id:'u2',name:'ThS. Trần Thu Hà',email:'giangvien@studyloop.vn',role:'teacher',department:'Bộ môn Điều dưỡng',passwordHash:hashPassword('StudyLoop123!')},
    {id:'u3',name:'Trần Quốc Bảo',email:'bao@studyloop.vn',role:'student',studentCode:'DD240219',className:'Điều dưỡng K24A',passwordHash:hashPassword('StudyLoop123!')},
    {id:'u4',name:'Lê Khánh Linh',email:'linh@studyloop.vn',role:'student',studentCode:'DD240301',className:'Điều dưỡng K24A',passwordHash:hashPassword('StudyLoop123!')}
  ];
  const db = { users, topics: TOPICS, quizzes: [QUIZ], resources: RESOURCES, attempts:[], audit:[] };
  const patterns = [
    ['u1', 24, [1,0,1,0,1,1,0,1,0,1,0,0]],
    ['u1', 11, [1,1,1,0,1,1,1,1,0,1,0,1]],
    ['u3', 7, [1,0,0,0,1,0,1,1,0,1,0,0]],
    ['u4', 5, [1,1,1,1,1,1,1,1,1,1,0,1]],
  ];
  patterns.forEach(([uid, age, mask], index) => {
    const answers = Object.fromEntries(QUIZ.questions.map((q, i) => [q.id, mask[i] ? q.correctId : q.options.find(o => o.id !== q.correctId).id]));
    const attempt = gradeAttempt(db, uid, QUIZ, answers);
    attempt.submittedAt = new Date(Date.now() - age * dayMs).toISOString();
    attempt.id = `seed-${index+1}`;
    attempt.analysis = buildRuleDraft(db, attempt);
    attempt.reviewStatus = index < 2 ? 'approved' : 'pending';
    if (attempt.reviewStatus === 'approved') { attempt.approvedAt = attempt.submittedAt; attempt.approvedBy = 'u2'; }
    db.attempts.push(attempt);
  });
  return db;
}
function readDB() { return JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); }
function writeDB(db) { fs.writeFileSync(DB_FILE + '.tmp', JSON.stringify(db, null, 2)); fs.renameSync(DB_FILE+'.tmp', DB_FILE); }
fs.mkdirSync(DATA_DIR, {recursive:true});
if (!fs.existsSync(DB_FILE)) writeDB(createSeed());
function uid(prefix) {return `${prefix}-${crypto.randomBytes(10).toString('hex')}`;}
function gradeAttempt(db, userId, quiz, answers) {
  const byTopic = Object.fromEntries(db.topics.map(t=>[t.id,{topicId:t.id,name:t.name,correct:0,total:0,percentage:0}]));
  const details = quiz.questions.map(q => {
    const validOption = q.options.some(o=>o.id === answers[q.id]);
    const selectedId = validOption ? answers[q.id] : null;
    const isCorrect = selectedId === q.correctId;
    const s = byTopic[q.topicId]; s.total++; if (isCorrect) s.correct++;
    return {questionId:q.id, topicId:q.topicId, selectedId, isCorrect};
  });
  for (const s of Object.values(byTopic)) s.percentage=Math.round((s.correct/s.total)*100);
  const score=details.filter(d=>d.isCorrect).length;
  return { id:uid('att'), userId, quizId:quiz.id, submittedAt:new Date().toISOString(),score,total:quiz.questions.length,percentage:Math.round(score/quiz.questions.length*100),topicStats:Object.values(byTopic),details,reviewStatus:'pending',approvedBy:null,approvedAt:null,deliveryStatus:'not_sent',analysis:null };
}
function prioritiesFor(db, attempt) {
  return attempt.topicStats.filter(s=>s.percentage<100).map(s=>{
    const t=db.topics.find(x=>x.id===s.topicId);
    const priorityScore = (100-s.percentage)+(t.critical ? 12:0);
    return {topicId:s.topicId,name:t.name,percentage:s.percentage,wrong:s.total-s.correct,critical:t.critical,score:priorityScore,level:s.percentage<50?'Cao':'Trung bình'};
  }).sort((a,b)=>b.score-a.score||a.name.localeCompare(b.name,'vi'));
}
function buildRuleDraft(db, attempt) {
  const priorities=prioritiesFor(db,attempt);
  const topics=priorities.length?priorities:attempt.topicStats.map(s=>({topicId:s.topicId,name:s.name,percentage:100,wrong:0,level:'Duy trì'}));
  const plan=[0,1,2].map(i=>{
    const topic=topics[i%topics.length];
    const resourceIds=db.resources.filter(r=>r.approved&&r.topicId===topic.topicId).slice(0,2).map(r=>r.id);
    return {day:i+1,focus:i===2?'Củng cố và tự đánh giá: '+topic.name:topic.name,durationMinutes:i===2?40:35,
      actions:[STUDY_ACTIONS[topic.topicId], i===2?'Tự làm lại các câu từng sai, ghi lại điều còn chưa chắc chắn và hỏi giảng viên nếu cần.':'Tự kiểm tra bằng 3–5 câu hỏi hoặc flashcard; ghi lại nội dung chưa nắm vững.'],resourceIds};
  });
  const summary=priorities.length ? `Bài kiểm tra đạt ${attempt.score}/${attempt.total} câu (${attempt.percentage}%). Ưu tiên ôn ${priorities.slice(0,2).map(x=>x.name).join(' và ')} do tỷ lệ trả lời đúng còn thấp. Nhận xét này dựa trên câu trả lời trắc nghiệm, không phản ánh trực tiếp kỹ năng thực hành lâm sàng.` : `Bài kiểm tra đạt ${attempt.score}/${attempt.total} câu (${attempt.percentage}%). Duy trì kiến thức bằng ôn tập ngắt quãng và các tình huống có hướng dẫn; điểm trắc nghiệm không thay thế đánh giá kỹ năng thực hành.`;
  return {source:'Quy tắc (chưa cấu hình OpenAI)',feedback:summary,priorities,plan};
}
function sanitizeAnalysis(db, candidate, rule) {
  if (!candidate || typeof candidate !== 'object' || typeof candidate.feedback !== 'string' || !Array.isArray(candidate.plan) || candidate.plan.length!==3) throw Error('Invalid AI schema');
  const resources=new Set(db.resources.filter(r=>r.approved).map(r=>r.id));
  const plan=candidate.plan.map((p,i)=>{
    if (p.day!==i+1 || typeof p.focus!=='string' || !Array.isArray(p.actions)) throw Error('Invalid AI plan');
    return {day:i+1,focus:p.focus.slice(0,150),durationMinutes:Number.isInteger(p.durationMinutes)?Math.max(10,Math.min(120,p.durationMinutes)):35,actions:p.actions.filter(s=>typeof s==='string').slice(0,3).map(s=>s.slice(0,350)),resourceIds:(Array.isArray(p.resourceIds)?p.resourceIds:[]).filter(id=>resources.has(id)).slice(0,3)};
  });
  if (!plan.every(p=>p.actions.length)) throw Error('Empty AI plan');
  return {source:'OpenAI GPT (bản nháp)',feedback:candidate.feedback.slice(0,1400),priorities:rule.priorities,plan};
}
async function tryAI(db, attempt, rule) {
  if (!process.env.OPENAI_API_KEY) return rule;
  const prompt = {result:{score:attempt.score,total:attempt.total,percentage:attempt.percentage,topicStats:attempt.topicStats},priorities:rule.priorities,
    approvedResources:db.resources.filter(r=>r.approved).map(r=>({id:r.id,topicId:r.topicId,title:r.title,minutes:r.minutes})),baselinePlan:rule.plan};
  const schema={type:'object',additionalProperties:false,required:['feedback','plan'],properties:{feedback:{type:'string'},plan:{type:'array',items:{type:'object',additionalProperties:false,required:['day','focus','durationMinutes','actions','resourceIds'],properties:{day:{type:'integer'},focus:{type:'string'},durationMinutes:{type:'integer'},actions:{type:'array',items:{type:'string'}},resourceIds:{type:'array',items:{type:'string'}}}}}}};
  try {
    const controller = new AbortController(); const timeout = setTimeout(()=>controller.abort(),12000);
    let response;
    try {
      response = await fetch('https://api.openai.com/v1/chat/completions',{method:'POST',headers:{'Authorization':`Bearer ${process.env.OPENAI_API_KEY}`,'Content-Type':'application/json'},signal:controller.signal,body:JSON.stringify({model:process.env.OPENAI_MODEL||'gpt-4.1-mini',temperature:0.2,response_format:{type:'json_schema',json_schema:{name:'studyloop_plan',strict:true,schema}},messages:[{role:'system',content:'Bạn là trợ lý thiết kế kế hoạch ôn tập cho sinh viên Điều dưỡng. Chỉ dựa trên thống kê trắc nghiệm do hệ thống chấm theo đáp án chuẩn. KHÔNG tự chấm, sửa điểm, phán đoán chắc chắn nguyên nhân sai hay đánh giá năng lực lâm sàng. Nêu hạn chế của suy luận từ bài trắc nghiệm. Chỉ dùng resourceIds đã cung cấp; không bịa liên kết. Tạo chính xác 3 ngày, mỗi ngày 2–3 hành động rõ ràng. Ngôn ngữ tiếng Việt chuẩn, ngắn gọn; nội dung cần giảng viên phê duyệt.'},{role:'user',content:JSON.stringify(prompt)}]})});
    } finally {clearTimeout(timeout);}
    if (!response.ok) throw Error('AI HTTP '+response.status);
    const data=await response.json();
    const candidate=JSON.parse(data?.choices?.[0]?.message?.content || '{}');
    return sanitizeAnalysis(db,candidate,rule);
  } catch(e) {console.warn('AI fallback:',e.message);return rule;}
}
function normalizeResource(input,db,old) {
  if(!input||typeof input!=='object')throw Object.assign(Error('Dữ liệu học liệu không hợp lệ.'),{status:400});
  const title=String(input.title||'').trim(),description=String(input.description||'').trim();
  const type=String(input.type||'Bài đọc').trim();const minutes=Number(input.minutes);
  if(title.length<4||title.length>150||description.length>500||!db.topics.some(t=>t.id===input.topicId)||!['Tài liệu PDF','Bài đọc','Checklist','Video'].includes(type)||!Number.isInteger(minutes)||minutes<1||minutes>240)throw Object.assign(Error('Thông tin học liệu không hợp lệ.'),{status:400});
  const rawUrl=String(input.url||'').trim();let url=null;
  if(rawUrl){let parsed;try{parsed=new URL(rawUrl);}catch{throw Object.assign(Error('Liên kết Google Drive không hợp lệ.'),{status:400});}
    if(parsed.protocol!=='https:'||!['drive.google.com','docs.google.com'].includes(parsed.hostname))throw Object.assign(Error('Chỉ cho phép liên kết HTTPS từ Google Drive hoặc Google Docs.'),{status:400});url=parsed.toString();
  }
  return {id:old?.id||uid('res'),title,topicId:input.topicId,type,minutes,description,url,approved:input.approved===true};
}
function safeUser(u) {if(!u)return null;const {passwordHash,...data}=u;return data;}
function publicQuiz(q){const {questions,...meta}=q;return {...meta,questionCount:questions.length,topicCount:new Set(questions.map(x=>x.topicId)).size};}
function safeQuestions(q){return {...publicQuiz(q),questions:q.questions.map(({id,topicId,text,options})=>({id,topicId,text,options}))};}
function readCookies(req){return Object.fromEntries((req.headers.cookie||'').split(';').map(x=>x.trim().split('=').map(decodeURIComponent)).filter(x=>x.length===2));}
function currentUser(req, db){const s=sessionMap.get(readCookies(req).sl_session);if(!s||s.expiresAt<Date.now()){if(s)sessionMap.delete(readCookies(req).sl_session);return null;}return db.users.find(u=>u.id===s.userId)||null;}
function send(res,status,obj,headers={}){const body=JSON.stringify(obj);res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...headers});res.end(body);}
function error(res,status,msg){send(res,status,{error:msg});}
async function bodyJson(req){let bytes=0,chunks=[];for await(const c of req){bytes+=c.length;if(bytes>MAX_BODY) throw Object.assign(Error('Dữ liệu quá lớn'),{status:413});chunks.push(c);}if(!bytes)return {};try{return JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{throw Object.assign(Error('JSON không hợp lệ'),{status:400});}}
function requireRole(res,u,role){if(!u){error(res,401,'Vui lòng đăng nhập.');return false;}if(role&&u.role!==role){error(res,403,'Không có quyền truy cập.');return false;}return true;}
function serialResult(db,attempt,viewer,expanded=false) {
  const result={id:attempt.id,userId:attempt.userId,quizId:attempt.quizId,quizTitle:db.quizzes.find(q=>q.id===attempt.quizId)?.title,submittedAt:attempt.submittedAt,score:attempt.score,total:attempt.total,percentage:attempt.percentage,topicStats:attempt.topicStats,reviewStatus:attempt.reviewStatus,approvedAt:attempt.approvedAt,deliveryStatus:attempt.deliveryStatus};
  if (viewer.role==='teacher' || attempt.reviewStatus==='approved') {
    result.analysis=attempt.analysis;
    if(expanded)result.details=attempt.details;
  }
  return result;
}
function ownOrTeacher(res,user,attempt){if(!attempt){error(res,404,'Không tìm thấy kết quả.');return false;}if(user.role==='teacher'||user.id===attempt.userId)return true;error(res,403,'Không có quyền truy cập.');return false;}
async function triggerApprovedWebhook(db, attempt) {
  if(!process.env.N8N_APPROVED_WEBHOOK_URL){attempt.deliveryStatus='not_configured';writeDB(db);return;}
  const user=db.users.find(u=>u.id===attempt.userId);
  const resources = db.resources.filter(r=>attempt.analysis.plan.some(day=>day.resourceIds.includes(r.id)));
  try {
    const controller=new AbortController();const t=setTimeout(()=>controller.abort(),9000);
    let response;
    try {response=await fetch(process.env.N8N_APPROVED_WEBHOOK_URL,{method:'POST',headers:{'Content-Type':'application/json','X-StudyLoop-Secret':process.env.N8N_WEBHOOK_SECRET||''},body:JSON.stringify({event:'studyloop.result.approved',attemptId:attempt.id,student:{name:user.name,email:user.email,studentCode:user.studentCode},quizTitle:db.quizzes.find(q=>q.id===attempt.quizId).title,score:attempt.score,total:attempt.total,percentage:attempt.percentage,analysis:attempt.analysis,resources}),signal:controller.signal});}finally{clearTimeout(t);}
    attempt.deliveryStatus=response.ok?'delivered_to_webhook':'webhook_error';
  } catch(e) {console.warn('Approval delivery:',e.message);attempt.deliveryStatus='webhook_error';}
  writeDB(db);
}
async function handleApi(req,res,url){
  const pathname=url.pathname;let db=readDB();const user=currentUser(req,db);const method=req.method;
  if(method==='GET'&&pathname==='/api/session')return send(res,200,{user:safeUser(user),features:{openaiConfigured:!!process.env.OPENAI_API_KEY,formsWebhookConfigured:!!process.env.FORMS_WEBHOOK_SECRET,approvalWebhookConfigured:!!process.env.N8N_APPROVED_WEBHOOK_URL,aiModel:process.env.OPENAI_API_KEY?(process.env.OPENAI_MODEL||'gpt-4.1-mini'):null}});
  if(method==='POST'&&pathname==='/api/login'){
    const ip=req.socket.remoteAddress||'local';const recent=(loginAttempts.get(ip)||[]).filter(t=>Date.now()-t<15*60000);if(recent.length>=12)return error(res,429,'Quá nhiều lần đăng nhập. Vui lòng thử lại sau.');
    const b=await bodyJson(req);const found=db.users.find(u=>u.email===String(b.email||'').trim().toLowerCase());
    if(!found||!validPassword(b.password,found.passwordHash)){recent.push(Date.now());loginAttempts.set(ip,recent);return error(res,401,'Email hoặc mật khẩu không chính xác.');}
    loginAttempts.delete(ip);const token=crypto.randomBytes(32).toString('hex');sessionMap.set(token,{userId:found.id,expiresAt:Date.now()+7*dayMs});
    const cookie=`sl_session=${token}; HttpOnly; Path=/; SameSite=Strict; Max-Age=604800${process.env.COOKIE_SECURE==='true'?'; Secure':''}`;
    return send(res,200,{user:safeUser(found)},{'Set-Cookie':cookie});
  }
  if(method==='POST'&&pathname==='/api/logout'){sessionMap.delete(readCookies(req).sl_session);return send(res,200,{ok:true},{'Set-Cookie':'sl_session=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0'});}
  if(method==='POST'&&pathname==='/api/integrations/forms'){
    if(!process.env.FORMS_WEBHOOK_SECRET)return error(res,503,'Chưa cấu hình FORMS_WEBHOOK_SECRET.');
    const supplied=req.headers['x-studyloop-secret']||'';
    const a=Buffer.from(String(supplied)),b=Buffer.from(process.env.FORMS_WEBHOOK_SECRET);
    if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return error(res,403,'Webhook secret không hợp lệ.');
    const input=await bodyJson(req);
    const student=db.users.find(u=>u.email===String(input.studentEmail||'').trim().toLowerCase()&&u.role==='student');
    const quiz=db.quizzes.find(q=>q.id===input.quizId&&q.published);
    if(!student||!quiz||!input.answers||typeof input.answers!=='object'||Array.isArray(input.answers))return error(res,400,'studentEmail, quizId hoặc answers không hợp lệ.');
    if(input.submissionId&&db.attempts.some(a=>a.externalSubmissionId===String(input.submissionId)))return send(res,200,{ok:true,duplicate:true});
    const attempt=gradeAttempt(db,student.id,quiz,input.answers);attempt.externalSubmissionId=input.submissionId?String(input.submissionId).slice(0,100):null;
    const rule=buildRuleDraft(db,attempt);db.attempts.unshift(attempt);writeDB(db);attempt.analysis=await tryAI(db,attempt,rule);
    db=readDB();const saved=db.attempts.find(a=>a.id===attempt.id);if(saved){saved.analysis=attempt.analysis;writeDB(db);}
    return send(res,201,{ok:true,attemptId:attempt.id,score:attempt.score,total:attempt.total,reviewStatus:'pending'});
  }
  if(!requireRole(res,user))return;
  if(method==='GET'&&pathname==='/api/dashboard'){
    if(user.role==='student'){
      const mine=db.attempts.filter(a=>a.userId===user.id).sort((a,b)=>new Date(b.submittedAt)-new Date(a.submittedAt));
      const last=mine[0]||null, approved=mine.find(a=>a.reviewStatus==='approved')||null;
      const completed=mine.filter(a=>a.reviewStatus==='approved');
      const avg=mine.length?Math.round(mine.reduce((s,a)=>s+a.percentage,0)/mine.length):0;
      return send(res,200,{role:user.role,attemptCount:mine.length,avg,latest:last?serialResult(db,last,user):null,latestApproved:approved?serialResult(db,approved,user):null,history:mine.map(a=>serialResult(db,a,user)),resources:db.resources.filter(r=>r.approved),topics:db.topics,quizzes:db.quizzes.filter(q=>q.published).map(publicQuiz),approvedCount:completed.length});
    }
    const pending=db.attempts.filter(a=>a.reviewStatus==='pending');const scored=db.attempts;const average=scored.length?Math.round(scored.reduce((s,a)=>s+a.percentage,0)/scored.length):0;
    return send(res,200,{role:user.role,studentCount:db.users.filter(u=>u.role==='student').length,submissionCount:scored.length,pendingCount:pending.length,approvedCount:scored.filter(a=>a.reviewStatus==='approved').length,avg:average,pending:pending.map(a=>({...serialResult(db,a,user),student:safeUser(db.users.find(u=>u.id===a.userId))})),recent:scored.slice().sort((a,b)=>new Date(b.submittedAt)-new Date(a.submittedAt)).map(a=>({...serialResult(db,a,user),student:safeUser(db.users.find(u=>u.id===a.userId))})),topics:db.topics,resources:db.resources,quizzes:db.quizzes.map(publicQuiz),students:db.users.filter(u=>u.role==='student').map(safeUser)});
  }
  if(method==='GET'&&pathname==='/api/quizzes')return send(res,200,{quizzes:db.quizzes.filter(q=>q.published||user.role==='teacher').map(publicQuiz)});
  const quizMatch=pathname.match(/^\/api\/quizzes\/([^/]+)$/);
  if(method==='GET'&&quizMatch){const quiz=db.quizzes.find(q=>q.id===quizMatch[1]&&(q.published||user.role==='teacher'));if(!quiz)return error(res,404,'Không tìm thấy bài kiểm tra.');return send(res,200,{quiz:safeQuestions(quiz),topics:db.topics});}
  const submitMatch=pathname.match(/^\/api\/quizzes\/([^/]+)\/submit$/);
  if(method==='POST'&&submitMatch){if(!requireRole(res,user,'student'))return;const quiz=db.quizzes.find(q=>q.id===submitMatch[1]&&q.published);if(!quiz)return error(res,404,'Không tìm thấy bài kiểm tra.');const input=await bodyJson(req);
    if(!input.answers||typeof input.answers!=='object'||Array.isArray(input.answers))return error(res,400,'Câu trả lời không hợp lệ.');
    const attempt=gradeAttempt(db,user.id,quiz,input.answers);const rule=buildRuleDraft(db,attempt);db.attempts.unshift(attempt);writeDB(db);
    const draft=await tryAI(db,attempt,rule);db=readDB();const target=db.attempts.find(a=>a.id===attempt.id);if(target){target.analysis=draft;writeDB(db);}
    return send(res,201,{result:serialResult(db,target||{...attempt,analysis:draft},user)});
  }
  if(method==='GET'&&pathname==='/api/results'){
    const arr=db.attempts.filter(a=>user.role==='teacher'||a.userId===user.id).sort((a,b)=>new Date(b.submittedAt)-new Date(a.submittedAt));
    return send(res,200,{results:arr.map(a=>({...serialResult(db,a,user),...(user.role==='teacher'?{student:safeUser(db.users.find(u=>u.id===a.userId))}:{})}))});
  }
  const resMatch=pathname.match(/^\/api\/results\/([^/]+)$/);
  if(method==='GET'&&resMatch){const a=db.attempts.find(x=>x.id===resMatch[1]);if(!ownOrTeacher(res,user,a))return;return send(res,200,{result:serialResult(db,a,user,true),student:user.role==='teacher'?safeUser(db.users.find(u=>u.id===a.userId)):null});}
  if(method==='GET'&&pathname==='/api/resources')return send(res,200,{resources:db.resources.filter(r=>r.approved||user.role==='teacher'),topics:db.topics});
  if(method==='POST'&&pathname==='/api/resources'){
    if(!requireRole(res,user,'teacher'))return;
    const input=await bodyJson(req);const resource=normalizeResource(input,db,null);
    db.resources.push(resource);db.audit.push({event:'resource_created',resourceId:resource.id,actor:user.id,at:new Date().toISOString()});writeDB(db);
    return send(res,201,{resource});
  }
  const resourceMatch=pathname.match(/^\/api\/resources\/([^/]+)$/);
  if(method==='PATCH'&&resourceMatch){
    if(!requireRole(res,user,'teacher'))return;
    const idx=db.resources.findIndex(r=>r.id===resourceMatch[1]);if(idx<0)return error(res,404,'Không tìm thấy học liệu.');
    const input=await bodyJson(req);const resource=normalizeResource(input,db,db.resources[idx]);
    db.resources[idx]=resource;db.audit.push({event:'resource_updated',resourceId:resource.id,actor:user.id,at:new Date().toISOString()});writeDB(db);
    return send(res,200,{resource});
  }
  if(method==='GET'&&pathname==='/api/students'){if(!requireRole(res,user,'teacher'))return;return send(res,200,{students:db.users.filter(u=>u.role==='student').map(u=>{const arr=db.attempts.filter(a=>a.userId===u.id).sort((a,b)=>new Date(b.submittedAt)-new Date(a.submittedAt));return {...safeUser(u),attemptCount:arr.length,lastScore:arr[0]?.percentage??null,history:arr.map(a=>({percentage:a.percentage,submittedAt:a.submittedAt}))};})});}
  const reviewMatch=pathname.match(/^\/api\/reviews\/([^/]+)$/);
  if(method==='PATCH'&&reviewMatch){if(!requireRole(res,user,'teacher'))return;
    const a=db.attempts.find(x=>x.id===reviewMatch[1]);if(!a)return error(res,404,'Không tìm thấy báo cáo.');if(a.reviewStatus==='approved')return error(res,409,'Báo cáo đã duyệt được khóa để bảo toàn lịch sử.');
    const input=await bodyJson(req);if(!['approve','save'].includes(input.action))return error(res,400,'Hành động không hợp lệ.');
    if(!a.analysis)return error(res,409,'Bản nháp chưa được tạo.');
    if(typeof input.feedback!=='string'||input.feedback.trim().length<12||input.feedback.length>2500||!Array.isArray(input.plan)||input.plan.length!==3)return error(res,400,'Nhận xét hoặc kế hoạch không hợp lệ.');
    const validR=new Set(db.resources.filter(x=>x.approved).map(x=>x.id));
    const validated=[];
    for(let i=0;i<3;i++){
      const p=input.plan[i];if(p.day!==i+1||typeof p.focus!=='string'||!p.focus.trim()||p.focus.length>180||!Array.isArray(p.actions)||!p.actions.length||p.actions.length>5||p.actions.some(x=>typeof x!=='string'||!x.trim()||x.length>600)||!Array.isArray(p.resourceIds)||p.resourceIds.some(x=>!validR.has(x)))return error(res,400,'Kế hoạch ngày '+(i+1)+' không hợp lệ.');
      validated.push({day:i+1,focus:p.focus.trim(),durationMinutes:Math.max(10,Math.min(120,parseInt(p.durationMinutes,10)||35)),actions:p.actions.map(x=>x.trim()),resourceIds:Array.from(new Set(p.resourceIds))});
    }
    a.analysis.feedback=input.feedback.trim();a.analysis.plan=validated;
    if(input.action==='approve'){a.reviewStatus='approved';a.approvedBy=user.id;a.approvedAt=new Date().toISOString();a.deliveryStatus='queued';}
    db.audit.push({event:input.action==='approve'?'approved':'draft_saved',attemptId:a.id,actor:user.id,at:new Date().toISOString()});writeDB(db);
    if(input.action==='approve')await triggerApprovedWebhook(db,a);
    return send(res,200,{ok:true,result:serialResult(db,a,user)});
  }
  if(method==='GET'&&pathname==='/api/teacher/export'){
    if(!requireRole(res,user,'teacher'))return;
    const rows=[['Attempt ID','Student code','Student','Email','Quiz','Score','Total','Percent','Status','Submitted at','Approved at']];
    for(const a of db.attempts){const u=db.users.find(x=>x.id===a.userId);rows.push([a.id,u.studentCode,u.name,u.email,a.quizId,a.score,a.total,a.percentage,a.reviewStatus,a.submittedAt,a.approvedAt||'']);}
    const csv='\uFEFF'+rows.map(r=>r.map(x=>'"'+String(x??'').replace(/"/g,'""')+'"').join(',')).join('\r\n');
    res.writeHead(200,{'Content-Type':'text/csv; charset=utf-8','Content-Disposition':'attachment; filename="studyloop-results.csv"','Cache-Control':'no-store'});return res.end(csv);
  }
  return error(res,404,'API không tồn tại.');
}
function serveStatic(req,res,url){
  if(req.method!=='GET'&&req.method!=='HEAD'){res.writeHead(405);return res.end();}
  let file=url.pathname==='/'?'index.html':url.pathname.replace(/^\/+/, '');
  if(!['index.html','app.js','styles.css','favicon.svg'].includes(file)){res.writeHead(404);return res.end('Not found');}
  const abs=path.join(PUBLIC_DIR,file);
  fs.readFile(abs,(err,buf)=>{if(err){res.writeHead(404);return res.end('Not found');}
    const mime={'html':'text/html; charset=utf-8','js':'application/javascript; charset=utf-8','css':'text/css; charset=utf-8','svg':'image/svg+xml'}[file.split('.').pop()];
    res.writeHead(200,{'Content-Type':mime,'Cache-Control':'no-cache','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"});res.end(req.method==='HEAD'?'':buf);
  });
}
const server=http.createServer(async(req,res)=>{try{
  const url=new URL(req.url,`http://${req.headers.host||'localhost'}`);
  // Render Health Check: respond successfully before static/API routing.
  if ((req.method === 'GET' || req.method === 'HEAD') &&
      (url.pathname === '/healthz' || url.pathname === '/api/health')) {
    res.writeHead(200, {'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store'});
    return res.end(req.method === 'HEAD' ? '' : 'ok');
  }
  if(req.method!=='GET'&&req.method!=='HEAD'){
    const origin=req.headers.origin;
    if(origin){try{const o=new URL(origin);if(o.host!==(req.headers.host||''))return error(res,403,'Origin không hợp lệ.');}catch{return error(res,403,'Origin không hợp lệ.');}}
  }
  if(url.pathname.startsWith('/api/'))return await handleApi(req,res,url);
  return serveStatic(req,res,url);
} catch(e){console.error('Request failed',e);return error(res,e.status||500,e.status?e.message:'Có lỗi xử lý yêu cầu.');}});
server.listen(PORT,HOST,()=>console.log(`AI StudyLoop running at http://${HOST}:${PORT}`));
