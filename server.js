const http=require('http'),fs=require('fs'),path=require('path');
http.createServer((req,res)=>{
 fs.readFile(path.join(__dirname,'index.html'),(e,d)=>{
  if(e){res.writeHead(500);return res.end('Erro')}
  res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});res.end(d)
 })
}).listen(process.env.PORT||3000);
