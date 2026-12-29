#requires -Version 5.1
# HDU Campus. Windows PowerShell 5.1. Run without parameters for setup.
[CmdletBinding()]
param([switch]$Check,[switch]$BuildOnly)
$ErrorActionPreference='Stop'
$source=@'
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Web.Script.Serialization;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Threading.Tasks;
using System.Windows.Markup;
[assembly: System.Reflection.AssemblyVersion("1.1.1.0")]
[assembly: System.Reflection.AssemblyProduct("HDU Campus")]
[assembly: System.Reflection.AssemblyTitle("杭电校园网")]

public static class HDUCampus {
    const string Host="https://login.hdu.edu.cn";
    const string TaskName="HDU-Campus-Hourly";
    static string stage="准备",detail="";
    static volatile bool submitted=false;
    static readonly string Dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"HDU-Campus");
    static readonly string Cred=Path.Combine(Dir,"campus.dpapi");
    static readonly string Log=Path.Combine(Dir,"status.log");
    static readonly string Hold=Path.Combine(Dir,"review.flag");
    static readonly string Sid=WindowsIdentity.GetCurrent().User.Value;
    static readonly UTF8Encoding Utf8=new UTF8Encoding(false);
    static string Get(Dictionary<string,object> j,string key) {
        return j.ContainsKey(key) ? Convert.ToString(j[key]) : "";
    }
    static void Record(string message) {
        if(File.Exists(Log) && new FileInfo(Log).Length>131072) File.WriteAllText(Log,"",Utf8);
        File.AppendAllText(Log,DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")+"  "+message+Environment.NewLine,Utf8);
    }
    static bool LocalIP(string ip) {
        IPAddress addr;
        if(!IPAddress.TryParse(ip,out addr)||!ip.StartsWith("10.")) return false;
        foreach(NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces()) {
            if(adapter.OperationalStatus!=OperationalStatus.Up) continue;
            foreach(UnicastIPAddressInformation x in adapter.GetIPProperties().UnicastAddresses)
                if(x.Address.Equals(addr)) return true;
        }
        return false;
    }
    static string Fetch(string path) { return Fetch(ref path,0); }
    static string Fetch(ref string path,int hops) {
        var r=(HttpWebRequest)WebRequest.Create(Host+path);
        r.Proxy=null; r.AllowAutoRedirect=false; r.Timeout=9000; r.ReadWriteTimeout=9000;
        r.UserAgent="HDU-Campus/2.0 Windows"; r.Referer=Host+"/"; r.KeepAlive=true;
        using(var res=(HttpWebResponse)r.GetResponse()) {
            if(hops>0 && (int)res.StatusCode>=300 && (int)res.StatusCode<400){
                Uri to;
                if(!Uri.TryCreate(r.RequestUri,res.Headers["Location"],out to) ||
                    to.GetLeftPart(UriPartial.Authority)!=Host || to.UserInfo!="")throw new InvalidDataException();
                path=to.PathAndQuery;
                res.Close();
                return Fetch(ref path,hops-1);
            }
            if((int)res.StatusCode!=200 || res.ContentLength>524288) throw new InvalidDataException();
            using(var sr=new StreamReader(res.GetResponseStream(),Utf8)){
                var b=new char[524289]; int n=sr.ReadBlock(b,0,b.Length);
                if(n>=b.Length) throw new InvalidDataException();
                return new string(b,0,n);
            }
        }
    }
    static Dictionary<string,object> Api(string method,params string[] pairs) {
        var url=new StringBuilder("/cgi-bin/"+method+"?callback=HDUCheck&_="+DateTime.UtcNow.Ticks);
        for(int i=0;i<pairs.Length;i+=2) url.Append("&"+pairs[i]+"="+Uri.EscapeDataString(pairs[i+1]));
        string response=Fetch(url.ToString()).Trim().TrimEnd(';');
        if(!response.StartsWith("HDUCheck(")||!response.EndsWith(")")) throw new InvalidDataException();
        return new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(response.Substring(9,response.Length-10));
    }
    public static string Status(Dictionary<string,object> info) {
        string e=Get(info,"error");
        if(e=="ok" && Get(info,"user_name")!="" && LocalIP(Get(info,"online_ip")))return "online";
        if(e=="not_online_error" || e=="not_online")return "offline";
        return "unknown";
    }
    static Dictionary<string,object> Probe(){ return Api("rad_user_info"); }
    static string Hex(HashAlgorithm algo,string payload) {
        using(algo) return BitConverter.ToString(algo.ComputeHash(Utf8.GetBytes(payload))).Replace("-","").ToLowerInvariant();
    }
    // Encoding used by the HDU SRun web client. No secrets written to logs.
    static uint[] Pack(string s,bool addLength) {
        var a=new uint[(s.Length+3)/4+(addLength?1:0)];
        for(int i=0;i<s.Length;i++) a[i/4]|=(uint)s[i]<<(8*(i%4));
        if(addLength)a[a.Length-1]=(uint)s.Length;
        return a;
    }
    static string Info(string json,string challenge) {
        uint[] v=Pack(json,true), k=Pack(challenge,false);
        int count=v.Length;
        uint z=v[count-1],sum=0;
        unchecked {
            for(int round=0;round<6+52/count;round++) {
                sum+=0x9e3779b9;
                int shift=(int)(sum>>2)&3;
                for(int p=0;p<count;p++){
                    uint y=v[(p+1)%count];
                    uint mix=((z>>5)^(y<<2))+((y>>3)^(z<<4)^(sum^y))+(k[(p&3)^shift]^z);
                    z=v[p]+=mix;
                }
            }
        }
        byte[] bytes=new byte[count*4];Buffer.BlockCopy(v,0,bytes,0,bytes.Length);
        const string plain="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const string srun="LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";
        var result=new StringBuilder("{SRBX1}");
        foreach(char c in Convert.ToBase64String(bytes)) result.Append(c=='='?'=':srun[plain.IndexOf(c)]);
        return result.ToString();
    }
    static string Q(string s){
        var quoted=new StringBuilder("\"");
        foreach(char c in s) {
            if(c=='"'||c=='\\') quoted.Append('\\').Append(c);
            else if(c<32||c>126) quoted.Append("\\u").Append(((int)c).ToString("x4"));
            else quoted.Append(c);
        }
        return quoted.Append('"').ToString();
    }
    public static string[] Payload(string user,string pw,string ip,string ac,string token) {
        if(!Regex.IsMatch(token,@"^[a-zA-Z0-9]{16,128}$")) throw new InvalidDataException();
        string json="{\"username\":"+Q(user)+",\"password\":"+Q(pw)+",\"ip\":"+Q(ip)+",\"acid\":"+Q(ac)+",\"enc_ver\":\"srun_bx1\"}";
        string info=Info(json,token);
        string mac=Hex(new HMACMD5(Utf8.GetBytes(token)),pw);
        string digest=Hex(SHA1.Create(),token+string.Join(token,new string[]{user,mac,ac,ip,"200","1",info}));
        return new string[]{"action","login","username",user,"password","{MD5}"+mac,"os","Windows 10","name","Windows","double_stack","0","chksum",digest,"info",info,"ac_id",ac,"ip",ip,"n","200","type","1"};
    }
    static string[] Portal() {
        stage="访问校园网认证页";
        string path="/";
        string page=Fetch(ref path,4);
        string ip=Regex.Match(page,@"\bip\s*:\s*[""']([\d.]+)[""']").Groups[1].Value;
        string ac=Regex.Match(path,@"[?&]ac_id=(\d+)").Groups[1].Value;
        if(ac=="")ac=Regex.Match(path,@"index_(\d+)\.html").Groups[1].Value;
        stage="匹配校园网网卡";
        if(!LocalIP(ip))throw new InvalidDataException();
        stage="识别校园网接入点";
        if(ac=="")throw new InvalidDataException();
        return new string[]{ip,ac};
    }
    static string Classify(Dictionary<string,object> reply){
        string err=Get(reply,"error"), code=Get(reply,"ecode"), msg=Get(reply,"error_msg"), success=Get(reply,"suc_msg");
        detail=Regex.IsMatch(code,@"^E\d{4}$")?"（"+code+"）":"";
        if(code=="E2620"||Regex.IsMatch(err+" "+success+" "+msg+" "+Get(reply,"res"),@"already[ _]online|已经在线",RegexOptions.IgnoreCase))return "already";
        if(err=="ok" && (success=="login_ok"||success=="") && (code==""||code=="E0000"||code=="0") && (msg==""||msg=="ok"))return "accepted";
        if(Regex.IsMatch(err+" "+msg,@"password_error|username_error|invalid_password|password is incorrect|用户名或密码错误|帐号或密码错误|账号或密码错误|密码错误|密码不正确",RegexOptions.IgnoreCase))return "credentials";
        return "unconfirmed";
    }
    static string Authenticate(string user,string pw,bool saved) {
        var cfg=Portal();
        string ip=cfg[0], ac=cfg[1];
        stage="获取学校认证参数";
        var c=Api("get_challenge","username",user,"ip",ip);
        if(Get(c,"error")!="ok" || (Get(c,"client_ip")!=""&&Get(c,"client_ip")!=ip))throw new InvalidDataException();
        var pairs=Payload(user,pw,ip,ac,Get(c,"challenge"));
        stage="提交校园网认证";
        if(saved) File.WriteAllText(Hold,"Pending response");
        submitted=true;
        return Classify(Api("srun_portal",pairs));
    }
    static void Save(string user,string pw) {
        byte[] plain=Utf8.GetBytes(user+"\n"+pw);
        try {
            var data=ProtectedData.Protect(plain,null,DataProtectionScope.CurrentUser);
            string tmp=Cred+".new"; File.WriteAllBytes(tmp,data);
            if(File.Exists(Cred)) File.Replace(tmp,Cred,null); else File.Move(tmp,Cred);
            if(File.Exists(Hold)) File.Delete(Hold);
            File.Delete(ProofFile);
        } finally {Array.Clear(plain,0,plain.Length);}
    }
    static string[] Load() {
        byte[] plain=ProtectedData.Unprotect(File.ReadAllBytes(Cred),null,DataProtectionScope.CurrentUser);
        try {return Utf8.GetString(plain).Split(new char[]{'\n'},2);}
        finally {Array.Clear(plain,0,plain.Length);}
    }
    static string report="";
    static int Report(int code,string text) {
        report=text; Record(text); return code;
    }
    static bool verified=false;
    static void MarkProof(){
        File.WriteAllLines(ProofFile,new[]{FileVersionInfoMarker(Cred),DateTime.Now.ToString("MM-dd HH:mm")});
    }
    static int Run(string[] once=null,bool explicitCheck=false) {
        verified=false; submitted=false; detail=""; stage="查询在线状态";
        using(var m=new Mutex(false,@"Local\HDUCampus-"+Sid)){
            try { if(!m.WaitOne(0)){report="另一次检查仍在运行，未重复提交。";return 8;} }catch(AbandonedMutexException){}
            try{
                string state="unknown";
                for(int n=0;n<3;n++){
                    try{var before=Probe();state=Status(before);}catch(WebException){}
                    if(state!="unknown")break;
                    if(n<2)Thread.Sleep(2500);
                }
                if(state=="online"&&!explicitCheck)return Report(0,"当前已在线，本次没有验证密码。"+(File.Exists(Hold)?"自动重试已暂停。":""));
                if(state=="unknown"&&explicitCheck)return 10;
                if(state!="offline"&&state!="online")return Report(5,"学校未返回明确的在线状态，未提交密码。");
                if(once==null&&!File.Exists(Cred))return Report(2,"未保存账号密码，无法自动登录。");
                if(once==null&&File.Exists(Hold))return Report(3,"上次认证未通过或未收到结果，已暂停提交。请核对后重新填写。");
                stage="读取本机加密配置";
                var secret=once??Load();
                // An online session cannot prove the password. Ask the owner to verify with the official form.
                if(state=="online")return 10;
                string answer=Authenticate(secret[0],secret[1],once==null);
                if(answer=="credentials")return Report(3,"学校拒绝了这组账号和密码"+detail+"。请核对后重新填写。");
                if(answer=="already"){
                    if(once==null)File.Delete(Hold);
                    if(explicitCheck)return 10;
                    return Report(4,"认证接口提示已在线"+detail+"，本次未核验密码。请点「验证一次」单独核对密码。");
                }
                if(answer!="accepted")return Report(4,"学校未确认登录成功"+detail+"。密码是否正确未知。"+(once==null?"已暂停重试。":""));
                stage="复查在线状态";
                if(once==null)File.Delete(Hold);
                for(int n=0;n<3;n++){
                    Thread.Sleep(1600);
                    try {
                        var info=Probe();
                        if(Status(info)=="online" && String.Equals(secret[0],Get(info,"user_name"),StringComparison.OrdinalIgnoreCase))
                        {
                            verified=true;
                            if(once==null) MarkProof();
                            return Report(0,"账号和密码验证通过。已确认本机使用该账号在线。");
                        }
                    } catch(Exception){}
                }
                return Report(4,"学校已接受本次认证，但还未确认本机使用该账号在线。");
            }catch(Exception e){
                return Report(6,stage+"失败（"+e.GetType().Name+"）。"+(submitted?(File.Exists(Hold)?"未取得明确结果，已暂停重试。":"未取得明确结果。"):"尚未提交密码。"));
            }finally{m.ReleaseMutex();}
        }
    }
    static dynamic Scheduler(){
        dynamic svc=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service"));
        svc.Connect();return svc;
    }
    static dynamic Definition(dynamic svc,string file,bool atLogon) {
        dynamic t=svc.NewTask(0);
        t.RegistrationInfo.Description="HDU i-HDU hourly online check and sign-in when offline";
        t.Principal.UserId=Sid; t.Principal.LogonType=3; t.Principal.RunLevel=0;
        t.Settings.Enabled=true;t.Settings.StartWhenAvailable=true;
        t.Settings.DisallowStartIfOnBatteries=false;t.Settings.StopIfGoingOnBatteries=false;
        t.Settings.MultipleInstances=2;t.Settings.ExecutionTimeLimit="PT4M";
        t.Settings.RunOnlyIfNetworkAvailable=false;
        var now=DateTime.Now;
        var next=now.Date.AddHours(now.Hour+1);
        dynamic trigger=t.Triggers.Create(1);
        trigger.StartBoundary=next.ToString("yyyy-MM-dd'T'HH:mm:ss");
        trigger.Repetition.Interval="PT1H";
        if(atLogon){
            dynamic logon=t.Triggers.Create(9);
            logon.UserId=Sid;logon.Delay="PT30S";
        }
        dynamic action=t.Actions.Create(0);action.Path=file;action.Arguments="--check";
        return t;
    }
    static readonly string ProofFile=Path.Combine(Dir,"verified.txt");
    static readonly string Self=System.Reflection.Assembly.GetExecutingAssembly().Location;
    static readonly string Exe=Path.Combine(Dir,"HDU-Campus-"+FileVersionInfoMarker(Self).Substring(0,16)+".exe");
    static string FileVersionInfoMarker(string path) {
        using(var hash=SHA256.Create())return BitConverter.ToString(hash.ComputeHash(File.ReadAllBytes(path))).Replace("-","");
    }
    static string LastProof(){
        if(File.Exists(Hold))return "认证暂停，请核对账号密码";
        if(File.Exists(Cred)&&File.Exists(ProofFile)){
            var parts=File.ReadAllLines(ProofFile);
            if(parts.Length==2&&parts[0]==FileVersionInfoMarker(Cred))return "上次验证通过  "+parts[1];
        }
        return File.Exists(Cred)?"已保存 · 等待验证":"尚未保存";
    }
    static dynamic OwnTask(dynamic root){
        foreach(dynamic item in root.GetTasks(1)){
            if(!String.Equals((string)item.Name,TaskName,StringComparison.OrdinalIgnoreCase))continue;
            dynamic acts=item.Definition.Actions;
            if(acts.Count!=1 || acts.Item(1).Type!=0 || (string)acts.Item(1).Arguments!="--check")throw new InvalidDataException();
            string path=(string)acts.Item(1).Path;
            if(!String.Equals(Path.GetDirectoryName(path),Dir,StringComparison.OrdinalIgnoreCase)||
               !Regex.IsMatch(Path.GetFileName(path),@"^HDU-Campus(?:-v2|-[A-F0-9]{16})?\.exe$",RegexOptions.IgnoreCase))throw new InvalidDataException();
            return item;
        }
        return null;
    }
    static bool HasStartup(dynamic task){
        if(task==null||!task.Enabled)return false;
        foreach(dynamic t in task.Definition.Triggers)if(t.Type==9&&t.Enabled)return true;
        return false;
    }
    static dynamic Install(bool startup){
        dynamic s=Scheduler(),root=s.GetFolder("\\");
        OwnTask(root);
        if(!File.Exists(Exe))File.Copy(Self,Exe,false);
        if(FileVersionInfoMarker(Exe)!=FileVersionInfoMarker(Self))throw new IOException();
        dynamic task=root.RegisterTaskDefinition(TaskName,Definition(s,Exe,startup),6,Sid,null,3,null);
        string period=(string)task.Definition.Triggers.Item(1).Repetition.Interval;
        if((period!="PT1H"&&period!="PT60M")||HasStartup(task)!=startup)throw new InvalidDataException();
        return task;
    }
    const string ReleasePage="https://github.com/YShenc233/HDU-Campus/releases/latest";
    static bool Newer(string json){
        var data=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(json);
        Version version;
        if(!Version.TryParse(Get(data,"tag_name").TrimStart('v'),out version))throw new InvalidDataException();
        return version>System.Reflection.Assembly.GetExecutingAssembly().GetName().Version;
    }
    static bool CheckUpdates(){
        var req=(HttpWebRequest)WebRequest.Create("https://api.github.com/repos/YShenc233/HDU-Campus/releases/latest");
        req.UserAgent="HDU-Campus-Windows";req.Accept="application/vnd.github+json";
        req.Timeout=9000;req.ReadWriteTimeout=9000;req.AllowAutoRedirect=false;
        using(var response=(HttpWebResponse)req.GetResponse()){
            if(response.StatusCode!=HttpStatusCode.OK || response.ContentLength>524288)throw new InvalidDataException();
            using(var reader=new StreamReader(response.GetResponseStream(),Utf8)){
                char[] buffer=new char[524289];int n=reader.ReadBlock(buffer,0,buffer.Length);
                if(n>=buffer.Length)throw new InvalidDataException();
                return Newer(new string(buffer,0,n));
            }
        }
    }
    // The official self-service form verifies a password without disconnecting i-HDU.
    // Its cookies only live inside one interactive verification. No timer can invoke this class.
    sealed class SelfService {
        const string Site="https://login.hdu.edu.cn:8800";
        readonly CookieContainer session=new CookieContainer();
        string csrf="";
        public System.Windows.Media.Imaging.BitmapImage Image;
        HttpWebRequest Request(string path){
            if(!path.StartsWith("/")||path.StartsWith("//")||path.Contains("\\"))throw new InvalidDataException();
            var r=(HttpWebRequest)WebRequest.Create(Site+path);
            r.Proxy=null;r.AllowAutoRedirect=false;r.Timeout=9000;r.ReadWriteTimeout=9000;
            r.UserAgent="HDU-Campus Windows";r.CookieContainer=session;r.Referer=Site+"/";
            r.CachePolicy=new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
            return r;
        }
        static byte[] Body(HttpWebResponse res,int max){
            if(res.StatusCode!=HttpStatusCode.OK || res.ContentLength>max)throw new InvalidDataException();
            using(var s=res.GetResponseStream()){
                using(var b=new MemoryStream()){
                    int count;byte[] buf=new byte[8192];
                    while((count=s.Read(buf,0,buf.Length))>0){
                        if(b.Length+count>max)throw new InvalidDataException();
                        b.Write(buf,0,count);
                    }
                    return b.ToArray();
                }
            }
        }
        public void Prepare(){
            string page;
            using(var res=(HttpWebResponse)Request("/").GetResponse())page=Utf8.GetString(Body(res,524288));
            if(!Regex.IsMatch(page,@"<form[^>]+id=""login-form""[^>]+action=""/""[^>]+method=""post""",RegexOptions.IgnoreCase)
                || !page.Contains("LoginForm[verifyCode]") || !page.Contains("LoginForm[username]") || !page.Contains("LoginForm[password]"))
                throw new InvalidDataException();
            csrf=WebUtility.HtmlDecode(Regex.Match(page,@"name=""_csrf-8800""\s+value=""([^""]+)""").Groups[1].Value);
            var src=WebUtility.HtmlDecode(Regex.Match(page,@"id=""loginform-verifycode-image""\s+src=""([^""]+)""").Groups[1].Value);
            if(csrf==""||!Regex.IsMatch(src,@"^/site/captcha(?:\?[^#\s]*)?$"))throw new InvalidDataException();
            using(var res=(HttpWebResponse)Request(src).GetResponse()){
                if(!res.ContentType.StartsWith("image/"))throw new InvalidDataException();
                using(var data=new MemoryStream(Body(res,262144))){
                    Image=new System.Windows.Media.Imaging.BitmapImage();
                    Image.BeginInit();Image.CacheOption=System.Windows.Media.Imaging.BitmapCacheOption.OnLoad;
                    Image.StreamSource=data;Image.EndInit();Image.Freeze();
                }
            }
        }
        public static string Verdict(string page){
            string message="";
            foreach(Match error in Regex.Matches(page,@"(?is)class=""[^""]*(?:error-summary|help-block|alert-danger)[^""]*""[^>]*>(.*?)</(?:p|span|div)>"))
                message+=" "+error.Groups[1].Value;
            message=WebUtility.HtmlDecode(Regex.Replace(message,"<[^>]+>",""));
            if(Regex.IsMatch(message,"验证码.*(错误|不正确|无效|过期|不匹配)"))return "code";
            if(Regex.IsMatch(message,"(密码|账号|帐号|用户名).{0,12}(错误|不正确|不存在|有误)"))return "rejected";
            if(!String.IsNullOrWhiteSpace(message)||page.Contains("LoginForm[password]")||page.Contains("id=\"login-form\""))return "unknown";
            if(Regex.IsMatch(page,@"(?i)(href|action)\s*=\s*[""'](?:https://login\.hdu\.edu\.cn:8800)?/(site|user|account)/logout(?:[?""'/])")
               || Regex.IsMatch(page,@"(?is)<(?:a|button)\b[^>]*>\s*(?:<i[^>]*>\s*</i>\s*)?退出登录\s*</(?:a|button)>")&&page.Contains("上网"))return "ok";
            return "unknown";
        }
        public string Submit(string account,string password,string code){
            var form=Request("/");
            form.Method="POST";form.ContentType="application/x-www-form-urlencoded";
            form.Headers["Origin"]=Site;
            var body=Utf8.GetBytes("_csrf-8800="+Uri.EscapeDataString(csrf)+"&LoginForm%5Busername%5D="+Uri.EscapeDataString(account)
                +"&LoginForm%5Bpassword%5D="+Uri.EscapeDataString(password)+"&LoginForm%5BverifyCode%5D="+Uri.EscapeDataString(code)+"&login-button=");
            try{
                form.ContentLength=body.Length;
                using(var s=form.GetRequestStream())s.Write(body,0,body.Length);
            }finally{Array.Clear(body,0,body.Length);}
            for(int n=0;n<4;n++){
                using(var res=(HttpWebResponse)form.GetResponse()){
                    int status=(int)res.StatusCode;
                    if(status==200)return Verdict(Utf8.GetString(Body(res,2097152)));
                    Uri to;
                    if((status!=302&&status!=303&&status!=301)||!Uri.TryCreate(form.RequestUri,res.Headers["Location"],out to)
                     ||to.GetLeftPart(UriPartial.Authority)!=Site||to.UserInfo!=""||to.AbsolutePath.Contains("logout"))return "unknown";
                    form=Request(to.PathAndQuery);
                }
            }
            return "unknown";
        }
    }
    sealed class PanelWindow : Window {
        readonly Canvas sheet;
        readonly TextBox user;
        readonly PasswordBox pass;
        readonly CheckBox remember,startup;
        readonly Button go,updates;
        readonly TextBlock state,proof,next,userHint,passHint;
        bool busy,editing,ready,hadStartup,hadSaved,checkingUpdate;
        string original="",current="unknown";
        DateTime due;
        T Find<T>(string name) where T:FrameworkElement {return (T)sheet.FindName(name);}
        void Tell(string text) {MessageBox.Show(this,text,"杭电校园网",MessageBoxButton.OK,MessageBoxImage.Information);}
        bool Ask(string text){return MessageBox.Show(this,text,"杭电校园网",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes;}
        bool SaveOn {get{return remember.IsChecked==true;}}
        bool BootOn {get{return startup.IsChecked==true;}}
        bool UsingStored {get{return hadSaved&&user.Text.Trim()==original&&pass.Password.Length==0;}}
        static Brush ColorOf(string hex){return (Brush)new BrushConverter().ConvertFromString(hex);}
        void Network(string value){
            current=value;
            bool ok=value=="online", down=value=="offline";
            state.Text=ok?"校园网已连接":down?"校园网未认证":value=="busy"?"正在检查…":"暂时无法确认";
            Find<System.Windows.Shapes.Ellipse>("Dot").Fill=ColorOf(ok?"#56D969":down?"#EC742B":"#C6C5BA");
            Find<Canvas>("Signal").Opacity=ok?1:.23;
            bool scheduled=due>DateTime.Now;
            next.Text=scheduled?"下次检查":due==DateTime.MinValue?"整点检查未开启":"等待整点检查";
            if(value=="unknown") next.Text="请检查校园网后重试";
            Find<TextBlock>("Due").Text=scheduled?due.ToString("HH:mm"):"";
        }
        void Hint(string text,bool success=false){
            proof.Text=text;
            proof.Foreground=ColorOf(success?"#244F37":File.Exists(Hold)?"#883713":"#434D43");
            Find<System.Windows.Shapes.Path>("ProofIcon").Data=Geometry.Parse(success?"M3 6L5.5 9L10 4":"M6.5 3v1 M6.5 6v4");
        }
        void Sync(){
            var verify=Find<Button>("Verify");
            verify.Visibility=Visibility.Collapsed;
            if(!ready){go.Content=busy?"检查中…":"重读设置";return;}
            userHint.Visibility=user.Text.Length==0?Visibility.Visible:Visibility.Collapsed;
            passHint.Visibility=pass.Password.Length==0?Visibility.Visible:Visibility.Collapsed;
            passHint.Text=UsingStored?"• • • • • • • •":"请输入校园网密码";
            passHint.Foreground=ColorOf(UsingStored?"#202420":"#63675F");
            passHint.FontSize=UsingStored?14:13;
            bool changed=hadSaved!=SaveOn||hadStartup!=BootOn;
            editing=pass.Password.Length>0||user.Text.Trim()!=original;
            go.Content=busy?"检查中…":editing?(SaveOn?"验证并保存":"验证登录"):changed?"应用设置":current=="offline"?(UsingStored?"重新认证":"登录校园网"):"立即检查";
            if(!busy){
                string message=editing?(SaveOn?"待验证 · 成功后仅保存在本机":"仅本次验证，不保存密码"):hadSaved&&!SaveOn?"应用后将清除本地凭据":LastProof();
                Hint(message,!editing&&message.StartsWith("上次验证通过"));
                if(UsingStored&&!changed)verify.Visibility=Visibility.Visible;
            }else Hint(submitted?"正在提交认证…":"正在查询校园网状态…");
        }
        void Busy(bool v){
            busy=v;
            user.IsEnabled=pass.IsEnabled=startup.IsEnabled=remember.IsEnabled=go.IsEnabled=!v;
            updates.IsEnabled=!v&&!checkingUpdate;
            if(v){submitted=false;Network("busy");}Sync();
        }
        void ShowSchedule(dynamic t){
            due=t!=null && t.Enabled?(DateTime)t.NextRunTime:DateTime.MinValue;
            startup.IsChecked=hadStartup=HDUCampus.HasStartup(t);
        }
        void ReadSettings(){
            ready=false;
            hadSaved=File.Exists(Cred);
            remember.IsChecked=hadSaved;
            original=hadSaved?Load()[0]:"";
            user.Text=original;pass.Clear();
            dynamic t=HDUCampus.OwnTask(Scheduler().GetFolder("\\"));
            if(t!=null&&t.Enabled&&!String.Equals((string)t.Definition.Actions.Item(1).Path,Exe,StringComparison.OrdinalIgnoreCase))t=HDUCampus.Install((bool)HDUCampus.HasStartup(t));
            ShowSchedule(t);ready=true;Sync();
        }
        async Task<string> Lookup(){
            return await Task.Run(delegate{try{return Status(Probe());}catch{return "unknown";}});
        }
        async void Open(object sender,EventArgs e){
            Busy(true);
            try{ReadSettings();Network(await Lookup());}
            catch(Exception ex){Network("unknown"); Tell("没有完整读取本机配置，原设置已保留。请检查 Windows 任务计划程序。\n"+ex.GetType().Name);}
            finally{Busy(false);}
        }
        void Apply(string account,string password,bool keep,bool boot,bool change){
            using(var m=new Mutex(false,@"Local\HDUCampus-"+Sid)){
                try{if(!m.WaitOne(0))throw new IOException();}catch(AbandonedMutexException){}
                try{
                    if(change||keep||boot) Install(boot);
                    if(keep && password.Length!=0)Save(account,password);
                    if(!keep&&hadSaved){File.Delete(Cred);File.Delete(Hold);File.Delete(ProofFile);}
                }finally{m.ReleaseMutex();}
            }
        }
        async Task<bool> VerifyOnline(string account,string password,bool saved){
            Hint("正在打开杭电自助服务…");
            try{
                var session=new SelfService();
                await Task.Run(()=>session.Prepare());
                if(!IsVisible)return false;
                var dialog=new Window{Owner=this,Title="杭电校园网 · 验证账号密码",ResizeMode=ResizeMode.NoResize,
                    WindowStartupLocation=WindowStartupLocation.CenterOwner,SizeToContent=SizeToContent.WidthAndHeight,
                    FontFamily=new FontFamily("Microsoft YaHei UI"),FontSize=14,Background=ColorOf("#F4F3EE"),Foreground=ColorOf("#212421")};
                var stack=new StackPanel{Width=348,Margin=new Thickness(22)};
                dialog.Content=stack;
                stack.Children.Add(new TextBlock{Text="验证校园网账号和密码",FontSize=19,FontWeight=FontWeights.Bold});
                stack.Children.Add(new TextBlock{Text="填写图形验证码后，助手会将这组账号和密码提交到杭电自助服务。不会主动注销校园网。",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,10,0,6)});
                stack.Children.Add(new TextBlock{Text="https://login.hdu.edu.cn:8800/",Foreground=ColorOf("#185641")});
                var row=new StackPanel{Orientation=Orientation.Horizontal,Margin=new Thickness(0,16,0,16)};
                var code=new TextBox{MaxLength=12,Width=124,Height=40,FontSize=19,Padding=new Thickness(8,0,0,0),VerticalContentAlignment=VerticalAlignment.Center};
                System.Windows.Automation.AutomationProperties.SetName(code,"图形验证码");
                var picture=new Image{Width=120,Height=48,Source=session.Image,Margin=new Thickness(12,0,12,0),Stretch=Stretch.Uniform};
                var reload=new Button{Content="换一张",Height=37,Width=76};
                row.Children.Add(code);row.Children.Add(picture);row.Children.Add(reload);stack.Children.Add(row);
                var buttons=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right};
                var cancel=new Button{Content="取消",IsCancel=true,Width=85,Height=36};
                var ok=new Button{Content="确认验证",IsDefault=true,Width=104,Height=36,Margin=new Thickness(10,0,0,0),IsEnabled=false};
                code.TextChanged+=delegate{ok.IsEnabled=reload.IsEnabled&&code.Text.Trim().Length>0;};
                ok.Click+=delegate{dialog.DialogResult=true;};
                reload.Click+=async delegate{
                    code.Clear();reload.IsEnabled=false;code.IsEnabled=false;
                    try{
                        var other=new SelfService();
                        await Task.Run(()=>other.Prepare());
                        session=other;picture.Source=other.Image;
                    }catch{if(dialog.IsVisible)MessageBox.Show(dialog,"刷新失败，请取消后重试。");}
                    finally{reload.IsEnabled=true;code.IsEnabled=true;code.Focus();}
                };
                buttons.Children.Add(cancel);buttons.Children.Add(ok);stack.Children.Add(buttons);
                dialog.ContentRendered+=delegate{code.Focus();};
                if(dialog.ShowDialog()!=true){report="已取消验证，未提交密码。";return false;}
                string answer=code.Text.Trim();code.Clear();submitted=true;Hint("正在核对账号和密码…");
                string result=await Task.Run(()=>session.Submit(account,password,answer));
                if(result=="ok"){
                    if(saved){
                        var currentPair=Load();
                        if(currentPair[0]!=account||currentPair[1]!=password){report="保存的凭据已变更，请重新验证。";return false;}
                        File.Delete(Hold);
                        MarkProof();
                    }
                    Record("杭电自助服务已确认账号密码。");return true;
                }
                if(result=="rejected"){
                    if(saved)File.WriteAllText(Hold,"Review credentials");
                    report="杭电自助服务拒绝了账号或密码，请核对后再试。";
                }else if(result=="code")report="图形验证码不正确或已过期，请重新验证。";
                else report="杭电自助服务没有返回明确的登录结果，无法确认密码。请在学校认证页核对。";
            }catch{report="暂时无法通过杭电自助服务完成验证，请检查校园网或稍后再试。";}
            return false;
        }
        async void Submit(object sender,RoutedEventArgs e){
            if(busy||checkingUpdate)return;
            if(!ready){Open(null,null);return;}
            bool manual=sender==Find<Button>("Verify");
            string name=user.Text.Trim(),pw=pass.Password;
            bool keep=SaveOn,boot=BootOn,change=hadSaved!=keep||hadStartup!=boot;
            bool fresh=pw.Length!=0;
            if(manual&&(!UsingStored||!keep||change))return;
            if(current=="offline"&&!UsingStored&&!editing&&!SaveOn&&!hadSaved&&!change){Hint("请先输入校园网账号和密码");user.Focus();return;}
            if((fresh||keep||editing)&&!Regex.IsMatch(name,@"^[a-zA-Z0-9._@+-]{1,100}$")){
                Hint("请核对校园网账号");user.Focus();return;
            }
            if((keep&&!UsingStored&&!fresh)||(editing&&!fresh)){
                Hint("请输入校园网密码");pass.Focus();return;
            }
            if(!keep&&hadSaved&&!Ask("应用后将删除本机保存的校园网账号和密码。整点检查仍会运行，掉线后需要手动登录。继续吗？"))return;
            if(!keep&&boot&&!hadStartup&&!hadSaved&&!Ask("未保存账号密码时，开机只能静默检查网络，无法自动登录。继续吗？"))return;
            Busy(true);
            try{
                // For a new pair authenticate from memory first. Do not replace a working profile on a failed submission.
                if(!manual&&!fresh){
                    if(change||((keep||boot)&&due==DateTime.MinValue))Apply(name,"",keep,boot,change);
                    ReadSettings();
                }
                string[] once=fresh?new string[]{name,pw}:null;
                int result=manual?10:await Task.Run(()=>Run(once,fresh));
                bool viaService=result==10;
                if(viaService){
                    string[] pair=once??Load();
                    verified=await VerifyOnline(pair[0],pair[1],once==null);
                    result=verified?0:4;
                }
                string outcome=report;
                if(!IsVisible)return;
                if(fresh&&verified){
                    Apply(name,pw,keep,boot,change);
                    if(keep)MarkProof();
                    ReadSettings();
                }
                Network(await Lookup());
                Busy(false);
                if(result==0&&verified){
                    Hint(keep?LastProof():"本次验证通过 · 未保存",true);
                    if(fresh||manual)Tell((viaService?"杭电自助服务已验证账号和密码。未更改当前上网会话。":"校园网认证通过，已确认本机使用该账号在线。")+(keep?"\n账号密码已加密保存在这台电脑上。":"\n本次没有保存密码。"));
                }else if(result==0){
                    if(!change)Tell("校园网已在线，本次没有重复提交密码。");
                }else if(result==2){Hint("未保存密码，请输入后登录");user.Focus();}
                else {
                    if(fresh||manual)Hint(result==3||outcome.Contains("拒绝")?"账号或密码未通过验证":"未能确认密码，请查看提示");
                    Tell(outcome+(fresh?"\n新输入的账号和密码未保存。":""));
                }
            }catch(Exception ex){
                Network("unknown");Tell("设置或检查未完成，请核对任务计划程序和本机配置。\n"+ex.GetType().Name);
                try{ReadSettings();}catch{ready=false;}
            }finally{if(busy)Busy(false);}
        }
        async void Update(object sender,RoutedEventArgs e){
            if(checkingUpdate||busy)return;
            checkingUpdate=true;updates.IsEnabled=false;
            var text=(TextBlock)((StackPanel)updates.Content).Children[1];text.Text="检查中…";
            try{
                bool available=await Task.Run(()=>CheckUpdates());
                if(!IsVisible)return;
                if(!available)Tell("已是最新版本。");
                else if(Ask("发现可用更新。要在浏览器里打开 GitHub 官方发布页吗？"))
                    System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(ReleasePage){UseShellExecute=true});
            }catch{if(IsVisible)Tell("暂时无法检查更新。请确认能访问 GitHub 后重试。");}
            finally{text.Text="检查更新";checkingUpdate=false;updates.IsEnabled=!busy;}
        }
        public PanelWindow(){
            Title="杭电校园网";
            WindowStyle=WindowStyle.None;ResizeMode=ResizeMode.NoResize;
            WindowStartupLocation=WindowStartupLocation.CenterScreen;
            AllowsTransparency=true;Background=Brushes.Transparent;
            double scale=Math.Min(1,Math.Min((SystemParameters.WorkArea.Height-12)/564,(SystemParameters.WorkArea.Width-12)/480));
            Width=480*scale;Height=564*scale;
            sheet=(Canvas)XamlReader.Parse(Markup);
            Content=new Viewbox{Child=sheet,Stretch=Stretch.Uniform};
            user=Find<TextBox>("User");pass=Find<PasswordBox>("Pass");
            go=Find<Button>("Go");updates=Find<Button>("Updates");
            state=Find<TextBlock>("State");next=Find<TextBlock>("Next");proof=Find<TextBlock>("Proof");
            remember=Find<CheckBox>("Remember");startup=Find<CheckBox>("Startup");
            userHint=Find<TextBlock>("UserHint");passHint=Find<TextBlock>("PassHint");
            remember.ToolTip="仅使用本机 Windows 账户加密保存，不同步到云端。关闭并应用将清除本地凭据。";
            startup.ToolTip="登录 Windows 后静默检查一次。整点检查独立运行，自动认证需要保存密码。";
            pass.ToolTip="输入新密码可替换保存的密码";
            updates.ToolTip="从 GitHub 正式发布页检查更新";
            Find<Border>("Drag").MouseLeftButtonDown+=delegate{DragMove();};
            Find<Button>("Min").Click+=delegate{WindowState=WindowState.Minimized;};
            Find<Button>("Close").Click+=delegate{Close();};
            Closing+=delegate(object obj,System.ComponentModel.CancelEventArgs ev){if(busy&&ready&&submitted)ev.Cancel=true;};
            user.TextChanged+=delegate{Sync();};pass.PasswordChanged+=delegate{Sync();};
            remember.Click+=delegate{Sync();};startup.Click+=delegate{Sync();};
            go.Click+=Submit;Find<Button>("Verify").Click+=Submit;updates.Click+=Update;
            ContentRendered+=Open;
            PreviewKeyDown+=delegate(object sender,System.Windows.Input.KeyEventArgs key){
                if(key.Key==System.Windows.Input.Key.Escape&&!busy)Close();
            };
            Network("busy");Busy(true);
            var timer=new System.Windows.Threading.DispatcherTimer{Interval=TimeSpan.FromSeconds(30)};
            timer.Tick+=async delegate{
                if(due==DateTime.MinValue||DateTime.Now<due.AddSeconds(3)||!ready||busy||editing||checkingUpdate||BootOn!=hadStartup||SaveOn!=hadSaved)return;
                try{
                    var t=HDUCampus.OwnTask(Scheduler().GetFolder("\\"));
                    DateTime stamp=t!=null&&t.Enabled?(DateTime)t.NextRunTime:DateTime.MinValue;
                    var status=await Lookup();
                    if(!busy&&!editing){due=stamp;Network(status);Sync();}
                }catch{}
            };
            timer.Start();Closed+=delegate{timer.Stop();};
        }
    }
    const string Markup=@"<Canvas xmlns=""http://schemas.microsoft.com/winfx/2006/xaml/presentation"" xmlns:x=""http://schemas.microsoft.com/winfx/2006/xaml""
    Width=""480"" Height=""564"" TextElement.FontFamily=""Noto Sans SC, Microsoft YaHei UI, Microsoft YaHei""
    TextElement.FontSize=""14"" TextElement.Foreground=""#212421"" TextOptions.TextFormattingMode=""Display"" UseLayoutRounding=""True"">
<Canvas.Resources>
    <Style TargetType=""Button"">
        <Setter Property=""Cursor"" Value=""Hand""/>
        <Setter Property=""Foreground"" Value=""#282B29""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""Button"">
                    <Border Name=""bg"" CornerRadius=""6"" Background=""Transparent"" BorderThickness=""1"">
                        <ContentPresenter HorizontalAlignment=""Center"" VerticalAlignment=""Center""/>
                    </Border>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""IsMouseOver"" Value=""True""><Setter TargetName=""bg"" Property=""Background"" Value=""#12000000""/></Trigger>
                        <Trigger Property=""IsPressed"" Value=""True""><Setter TargetName=""bg"" Property=""Background"" Value=""#20000000""/></Trigger>
                        <Trigger Property=""IsKeyboardFocused"" Value=""True""><Setter TargetName=""bg"" Property=""BorderBrush"" Value=""#295E4D""/></Trigger>
                        <Trigger Property=""IsEnabled"" Value=""False""><Setter Property=""Opacity"" Value="".6""/></Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>
    <Style x:Key=""Field"" TargetType=""Border"">
        <Setter Property=""BorderBrush"" Value=""#C5C7C1""/>
        <Setter Property=""BorderThickness"" Value=""1""/>
        <Setter Property=""CornerRadius"" Value=""6""/>
        <Setter Property=""Width"" Value=""209""/>
        <Setter Property=""Height"" Value=""43""/>
        <Setter Property=""Background"">
            <Setter.Value>
                <LinearGradientBrush StartPoint=""0,0"" EndPoint=""0,1""><GradientStop Color=""#E6E5E1"" Offset=""0""/><GradientStop Color=""#FCFBF9"" Offset=""0.11""/><GradientStop Color=""#F9F8F6"" Offset=""1""/></LinearGradientBrush>
            </Setter.Value>
        </Setter>
        <Style.Triggers><Trigger Property=""IsKeyboardFocusWithin"" Value=""True""><Setter Property=""BorderBrush"" Value=""#1A6545""/></Trigger></Style.Triggers>
    </Style>
    <Style TargetType=""CheckBox"">
        <Setter Property=""Cursor"" Value=""Hand""/>
        <Setter Property=""FontSize"" Value=""15""/>
        <Setter Property=""FontWeight"" Value=""Medium""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""CheckBox"">
                    <Grid Background=""Transparent"">
                        <Border x:Name=""focus"" BorderThickness=""1"" Margin=""-5,1"" CornerRadius=""6""/>
                        <ContentPresenter VerticalAlignment=""Center"" HorizontalAlignment=""Left""/>
                        <Border HorizontalAlignment=""Right"" Width=""50"" Height=""27"" Background=""White"" CornerRadius=""6"" Margin=""0,1,0,0""/>
                        <Border HorizontalAlignment=""Right"" Width=""50"" Height=""26"" BorderThickness=""1"" BorderBrush=""#31322F"" CornerRadius=""6"">
                            <Border.Background>
                                <LinearGradientBrush StartPoint=""0,0"" EndPoint=""0,1""><GradientStop Color=""#242522"" Offset=""0""/><GradientStop Color=""#494B46"" Offset="".26""/><GradientStop Color=""#3A3B36"" Offset=""1""/></LinearGradientBrush>
                            </Border.Background>
                            <Grid>
                                <Ellipse Name=""off"" HorizontalAlignment=""Right"" Margin=""0,0,7,0"" Width=""8"" Height=""8"" Stroke=""#E2E3DF"" StrokeThickness=""1.5""/>
                                <Rectangle Name=""on"" HorizontalAlignment=""Left"" Width=""3"" Height=""9"" Margin=""9,0,0,0"" Fill=""#90F0A6"" Visibility=""Hidden""/>
                                <Border Name=""knob"" Background=""#EEEDE9"" HorizontalAlignment=""Left"" Width=""24"" Height=""20"" Margin=""2,0"" CornerRadius=""3"" BorderThickness=""1"" BorderBrush=""#DEDDD6"">
                                    <Rectangle RadiusX=""2"" RadiusY=""2"">
                                        <Rectangle.Fill>
                                            <DrawingBrush TileMode=""Tile"" ViewportUnits=""Absolute"" Viewport=""0,0,3,18"">
                                                <DrawingBrush.Drawing><DrawingGroup>
                                                    <GeometryDrawing Brush=""#E4E3DF"" Geometry=""M0,0h3v18h-3Z""/>
                                                    <GeometryDrawing Brush=""#FFFFFF"" Geometry=""M1.4,0h1.4v18h-1.4Z""/>
                                                </DrawingGroup></DrawingBrush.Drawing>
                                            </DrawingBrush>
                                        </Rectangle.Fill>
                                    </Rectangle>
                                </Border>
                            </Grid>
                        </Border>
                    </Grid>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""IsChecked"" Value=""True"">
                            <Setter TargetName=""knob"" Property=""HorizontalAlignment"" Value=""Right""/>
                            <Setter TargetName=""off"" Property=""Visibility"" Value=""Hidden""/>
                            <Setter TargetName=""on"" Property=""Visibility"" Value=""Visible""/>
                        </Trigger>
                        <Trigger Property=""IsMouseOver"" Value=""True""><Setter TargetName=""focus"" Property=""Background"" Value=""#08000000""/></Trigger>
                        <Trigger Property=""IsKeyboardFocused"" Value=""True""><Setter TargetName=""focus"" Property=""BorderBrush"" Value=""#295E4D""/></Trigger>
                        <Trigger Property=""IsEnabled"" Value=""False""><Setter Property=""Opacity"" Value="".65""/></Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>
</Canvas.Resources>
<Border Width=""480"" Height=""564"" CornerRadius=""16"" BorderThickness=""1"" BorderBrush=""#20000000"">
    <Border.Background><LinearGradientBrush StartPoint=""0,0"" EndPoint=""1,.8"">
        <GradientStop Color=""#F6F5EF"" Offset=""0""/><GradientStop Color=""#E8E7E2"" Offset=""1""/>
    </LinearGradientBrush></Border.Background>
</Border>
<Border x:Name=""Drag"" Width=""480"" Height=""59"" Background=""Transparent""/>
<Ellipse Canvas.Left=""24"" Canvas.Top=""22"" Width=""16"" Height=""16"" Fill=""#D1D0CB""/>
<Ellipse Canvas.Left=""26"" Canvas.Top=""24"" Width=""12"" Height=""12"" Fill=""#575B52""/>
<Ellipse x:Name=""Dot"" Canvas.Left=""28"" Canvas.Top=""26"" Width=""8"" Height=""8"" Fill=""#949A92""/>
<Ellipse Canvas.Left=""29"" Canvas.Top=""26"" Width=""6"" Height=""5""><Ellipse.Fill><RadialGradientBrush><GradientStop Color=""#96FFFFFF"" Offset=""0""/><GradientStop Color=""#00FFFFFF"" Offset=""1""/></RadialGradientBrush></Ellipse.Fill></Ellipse>
<TextBlock Canvas.Left=""48"" Canvas.Top=""19"" FontWeight=""Bold"" FontSize=""15"" Text=""杭电校园网"" IsHitTestVisible=""False""/>
<Button x:Name=""Updates"" Canvas.Left=""310"" Canvas.Top=""12"" Width=""91"" Height=""36"" AutomationProperties.Name=""检查更新"" TabIndex=""7"">
    <StackPanel Orientation=""Horizontal"">
        <Path Data=""M13,7A6,6 0 0 0 2,4L1,6M1,2V6H5 M1,9A6,6 0 0 0 12,12L13,10M13,14V10H9"" Stroke=""#282B29"" StrokeThickness=""1.4"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round"" Margin=""1,0,7,0"" VerticalAlignment=""Center""/>
        <TextBlock Text=""检查更新"" FontSize=""13"" VerticalAlignment=""Center""/>
    </StackPanel>
</Button>
<Button x:Name=""Min"" Canvas.Left=""401"" Canvas.Top=""12"" Width=""32"" Height=""36"" AutomationProperties.Name=""最小化"" TabIndex=""8""><Path Stroke=""#333631"" StrokeThickness=""1.3"" Data=""M0 0H10""/></Button>
<Button x:Name=""Close"" Canvas.Left=""433"" Canvas.Top=""12"" Width=""30"" Height=""36"" AutomationProperties.Name=""关闭"" TabIndex=""9""><Path Stroke=""#333631"" StrokeThickness=""1.3"" Data=""M0 0L9 9M9 0L0 9""/></Button>
<Path Stroke=""#C8C9C1"" StrokeThickness=""1"" SnapsToDevicePixels=""True"" Data=""M25 59H455 M25 224H455 M25 363H455""/>
<Border Canvas.Left=""25"" Canvas.Top=""81"" CornerRadius=""9"" Width=""279"" Height=""123"" Background=""#FCFCFA""/>
<Border Canvas.Left=""25"" Canvas.Top=""80"" CornerRadius=""9"" Width=""279"" Height=""123"" BorderBrush=""#929980"" BorderThickness=""1"">
    <Border.Background><LinearGradientBrush StartPoint=""0,0"" EndPoint=""0.75,1""><GradientStop Color=""#CCD6BB"" Offset=""0""/><GradientStop Color=""#BAC6A9"" Offset=""1""/></LinearGradientBrush></Border.Background>
    <Grid>
        <Border CornerRadius=""8""><Border.Background><LinearGradientBrush StartPoint=""0,0"" EndPoint=""0,1""><GradientStop Color=""#58334025"" Offset=""0""/><GradientStop Color=""#00334025"" Offset="".06""/></LinearGradientBrush></Border.Background></Border>
        <Border CornerRadius=""8""><Border.Background><LinearGradientBrush StartPoint=""0,0"" EndPoint=""1,0""><GradientStop Color=""#28334025"" Offset=""0""/><GradientStop Color=""#00334025"" Offset="".018""/><GradientStop Color=""#00334025"" Offset="".982""/><GradientStop Color=""#28334025"" Offset=""1""/></LinearGradientBrush></Border.Background></Border>
        <Border CornerRadius=""8""><Border.Background>
            <DrawingBrush TileMode=""Tile"" ViewportUnits=""Absolute"" Viewport=""0,0,10,3"">
                <DrawingBrush.Drawing><DrawingGroup>
                    <GeometryDrawing Brush=""Transparent"" Geometry=""M0 0H10V3H0Z""/>
                    <GeometryDrawing Brush=""#10364B25"" Geometry=""M0 0H10V1H0Z""/>
                </DrawingGroup></DrawingBrush.Drawing>
            </DrawingBrush>
        </Border.Background></Border>
    </Grid>
</Border>
<TextBlock x:Name=""Network"" Canvas.Left=""44"" Canvas.Top=""97"" FontFamily=""Consolas"" FontSize=""17"" Foreground=""#1C3023"" FontWeight=""Bold"" Text=""i-HDU""/>
<Canvas x:Name=""Signal"" Canvas.Left=""253"" Canvas.Top=""99"" Width=""32"" Height=""17"">
    <Path Fill=""#304330"" Data=""M0 17v-5h4v5Z M7 17v-8h4v8Z M14 17v-11h4v11Z M21 17v-14h4v14Z M28 17v-17h4v17Z""/>
</Canvas>
<TextBlock x:Name=""State"" Canvas.Left=""43"" Canvas.Top=""122"" FontSize=""26"" FontWeight=""Bold"" Foreground=""#1C3023"" Text=""正在检查…""/>
<Ellipse Canvas.Left=""46"" Canvas.Top=""172"" Width=""12"" Height=""12"" Stroke=""#1C3023"" StrokeThickness=""1.3""/>
<Path Data=""M52 174V178L55 180"" Stroke=""#1C3023"" StrokeThickness=""1.25""/>
<TextBlock x:Name=""Next"" Width=""145"" Canvas.Left=""66"" Canvas.Top=""168"" Foreground=""#1C3023"" FontSize=""13""/>
<TextBlock x:Name=""Due"" Canvas.Left=""211"" Width=""74"" Canvas.Top=""168"" TextAlignment=""Right"" FontFamily=""Consolas"" FontSize=""18"" FontWeight=""Bold"" Foreground=""#1C3023""/>
<Rectangle Width=""120"" Height=""120"" Canvas.Left=""328"" Canvas.Top=""82"">
    <Rectangle.Fill><DrawingBrush TileMode=""Tile"" ViewportUnits=""Absolute"" Viewport=""0,0,10,10"">
        <DrawingBrush.Drawing><DrawingGroup>
            <GeometryDrawing Brush=""Transparent"" Geometry=""M0 0H10V10H0Z""/>
            <GeometryDrawing Brush=""#FFFFFF""><GeometryDrawing.Geometry><EllipseGeometry Center=""5,5.5"" RadiusX=""2.8"" RadiusY=""2.8""/></GeometryDrawing.Geometry></GeometryDrawing>
            <GeometryDrawing Brush=""#474942""><GeometryDrawing.Geometry><EllipseGeometry Center=""5,5"" RadiusX=""2.2"" RadiusY=""2.2""/></GeometryDrawing.Geometry></GeometryDrawing>
        </DrawingGroup></DrawingBrush.Drawing>
    </DrawingBrush></Rectangle.Fill>
</Rectangle>
<TextBlock Canvas.Left=""25"" Canvas.Top=""245"" FontSize=""13"" Text=""账号""/>
<TextBlock Canvas.Left=""246"" Canvas.Top=""245"" FontSize=""13"" Text=""密码""/>
<Border Style=""{StaticResource Field}"" Canvas.Left=""25"" Canvas.Top=""272"">
    <Grid>
        <TextBlock x:Name=""UserHint"" VerticalAlignment=""Center"" Margin=""14,0"" FontSize=""13"" Foreground=""#63675F"" Text=""请输入校园网账号"" IsHitTestVisible=""False""/>
        <TextBox x:Name=""User"" TabIndex=""1"" AutomationProperties.Name=""校园网账号"" FontFamily=""Consolas, Microsoft YaHei UI"" FontWeight=""Bold"" FontSize=""16"" VerticalContentAlignment=""Center"" MaxLength=""100"" Margin=""12,0"" Padding=""0"" BorderThickness=""0"" Background=""Transparent"" Foreground=""#212421""/>
    </Grid>
</Border>
<Border Style=""{StaticResource Field}"" Canvas.Left=""246"" Canvas.Top=""272"">
    <Grid>
        <TextBlock x:Name=""PassHint"" FontFamily=""Arial, Microsoft YaHei UI"" VerticalAlignment=""Center"" Margin=""14,0"" FontSize=""13"" Foreground=""#63675F"" Text=""请输入校园网密码"" IsHitTestVisible=""False""/>
        <PasswordBox x:Name=""Pass"" TabIndex=""2"" AutomationProperties.Name=""校园网密码"" FontFamily=""Arial"" FontSize=""16"" VerticalContentAlignment=""Center"" MaxLength=""200"" Margin=""12,0"" Padding=""0"" BorderThickness=""0"" Background=""Transparent"" Foreground=""#212421""/>
    </Grid>
</Border>
<Ellipse Canvas.Left=""26"" Canvas.Top=""335"" Width=""13"" Height=""13"" Stroke=""#26553D"" StrokeThickness=""1.3""/>
<Path x:Name=""ProofIcon"" Canvas.Left=""26"" Canvas.Top=""335"" Stroke=""#26553D"" StrokeThickness=""1.3"" Data=""M6.5 3v1 M6.5 6v4""/>
<TextBlock x:Name=""Proof"" Canvas.Left=""48"" Canvas.Top=""332"" Width=""314"" FontFamily=""Consolas, Noto Sans SC, Microsoft YaHei UI"" FontSize=""13"" Foreground=""#434D43"" Text=""正在读取设置"" TextTrimming=""CharacterEllipsis""/>
<Button x:Name=""Verify"" Canvas.Left=""369"" Canvas.Top=""325"" Width=""86"" Height=""32"" Foreground=""#155C42"" FontSize=""13"" FontWeight=""SemiBold"" TabIndex=""3"" Content=""验证一次"" ToolTip=""通过杭电自助服务验证已保存的密码，不主动断网。"" Visibility=""Collapsed""/>
<CheckBox x:Name=""Remember"" Canvas.Left=""25"" Canvas.Top=""379"" Width=""301"" Height=""50"" TabIndex=""4"" AutomationProperties.Name=""保存账号密码（本地）"">
    <TextBlock>保存账号密码<Run Foreground=""#185641"" FontWeight=""Bold"">（本地）</Run></TextBlock>
</CheckBox>
<CheckBox x:Name=""Startup"" Canvas.Left=""25"" Canvas.Top=""429"" Width=""301"" Height=""50"" TabIndex=""5"" AutomationProperties.Name=""开机静默启动"" Content=""开机静默启动""/>
<Button x:Name=""Go"" Canvas.Left=""350"" Canvas.Top=""379"" Width=""105"" Height=""105"" TabIndex=""6"" IsDefault=""True"" Content=""立即检查"" Foreground=""White"" FontSize=""14"" FontWeight=""Bold"">
    <Button.Template>
        <ControlTemplate TargetType=""Button"">
            <Grid>
                <Ellipse x:Name=""rim"" Fill=""#D5D4CF"" Stroke=""#D0CFCB"" StrokeThickness=""1""/>
                <Grid x:Name=""cap"" Margin=""6"">
                    <Ellipse Stroke=""#EB793E"" StrokeThickness="".8"">
                        <Ellipse.Fill><LinearGradientBrush StartPoint=""0,0"" EndPoint=""0,1"">
                            <GradientStop Color=""#FFB37E"" Offset=""0""/><GradientStop Color=""#F3783D"" Offset="".05""/>
                            <GradientStop Color=""#E6551E"" Offset="".68""/><GradientStop Color=""#D64E1C"" Offset="".91""/><GradientStop Color=""#AF370C"" Offset=""1""/>
                        </LinearGradientBrush></Ellipse.Fill>
                    </Ellipse>
                    <StackPanel HorizontalAlignment=""Center"" VerticalAlignment=""Center"">
                        <Path Data=""M12 0V12 M5 4A11 11 0 1 0 19 4"" Stroke=""White"" StrokeThickness=""2.4"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round"" HorizontalAlignment=""Center""/>
                        <ContentPresenter HorizontalAlignment=""Center"" Margin=""0,6,0,0""/>
                    </StackPanel>
                </Grid>
            </Grid>
            <ControlTemplate.Triggers>
                <Trigger Property=""IsMouseOver"" Value=""True""><Setter TargetName=""rim"" Property=""Fill"" Value=""#C4C3BC""/></Trigger>
                <Trigger Property=""IsPressed"" Value=""True""><Setter TargetName=""cap"" Property=""Margin"" Value=""8""/></Trigger>
                <Trigger Property=""IsKeyboardFocused"" Value=""True""><Setter TargetName=""rim"" Property=""Stroke"" Value=""#185641""/><Setter TargetName=""rim"" Property=""StrokeThickness"" Value=""2""/></Trigger>
                <Trigger Property=""IsEnabled"" Value=""False""><Setter TargetName=""cap"" Property=""Opacity"" Value="".68""/></Trigger>
            </ControlTemplate.Triggers>
        </ControlTemplate>
    </Button.Template>
</Button>
<Path Stroke=""#888B82"" SnapsToDevicePixels=""True"" StrokeThickness=""1"" Data=""M26 550v-12 M34 550v-4 M42 550v-4 M50 550v-7 M58 550v-4 M66 550v-4 M74 550v-7 M81 550v-4 M89 550v-4 M97 550v-12 M105 550v-4 M113 550v-4 M121 550v-7 M129 550v-4 M137 550v-4 M145 550v-7 M153 550v-4 M161 550v-4 M169 550v-12 M177 550v-4 M185 550v-4 M192 550v-7 M200 550v-4 M208 550v-4 M216 550v-7 M224 550v-4 M232 550v-4 M240 550v-12 M248 550v-4 M256 550v-4 M264 550v-7 M272 550v-4 M280 550v-4 M288 550v-7 M295 550v-4 M303 550v-4 M311 550v-12 M319 550v-4 M327 550v-4 M335 550v-7 M343 550v-4 M351 550v-4 M359 550v-7 M367 550v-4 M375 550v-4 M383 550v-12 M391 550v-4 M399 550v-4 M406 550v-7 M414 550v-4 M422 550v-4 M430 550v-7 M438 550v-4 M446 550v-4 M454 550v-12""/>
</Canvas>";
    [STAThread]
    public static int Main(string[] args){
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        if(args.Length==1 && args[0]=="--portal"){
            try{return Portal()[1].Length>0?0:5;}catch{return 6;}
        }
        if(args.Length==1 && args[0]=="--probe") {
            try{return Status(Probe())=="online"?0:5;}catch{return 6;}
        }
        if(args.Length==1 && args[0]=="--test"){
            dynamic d=Definition(Scheduler(),Self,true);
            return (d.Triggers.Count==2 && d.Actions.Count==1 && ((string)d.Triggers.Item(1).StartBoundary).EndsWith(":00:00") && ((string)d.Triggers.Item(1).Repetition.Interval=="PT1H" || (string)d.Triggers.Item(1).Repetition.Interval=="PT60M"))?0:7;
        }
        Directory.CreateDirectory(Dir);
        if(args.Length==1 && args[0]=="--check")return Run();
        if(args.Length==1&&args[0]=="--updates"){try{return CheckUpdates()?1:0;}catch{return 9;}}
        bool first;
        using(var mutex=new Mutex(true,@"Local\HDUCampus-Panel-"+Sid,out first)){
            if(!first){MessageBox.Show("助手已打开，请从任务栏切换。","杭电校园网");return 0;}
            return new Application().Run(new PanelWindow());
        }
    }
}
'@
$exe=[System.IO.Path]::ChangeExtension($PSCommandPath,'.exe')
if($BuildOnly -or !(Test-Path -LiteralPath $exe)){
    $compiler=Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
    $temp=Join-Path ([IO.Path]::GetTempPath()) ('HDU-'+[Guid]::NewGuid().ToString('N')+'.cs')
    try{
        [IO.File]::WriteAllText($temp,$source,[Text.UTF8Encoding]::new($true))
        # Draw the same campus mark for Explorer and the Windows taskbar.
        Add-Type -AssemblyName System.Drawing
        $ico=$temp+'.ico'
        $bmp=[Drawing.Bitmap]::new(64,64)
        $g=[Drawing.Graphics]::FromImage($bmp)
        $g.SmoothingMode='AntiAlias'
        $ink=[Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml('#253A30'))
        $pen=[Drawing.Pen]::new([Drawing.ColorTranslator]::FromHtml('#D6E6BD'),4)
        $pen.StartCap=$pen.EndCap='Round'
        $pen.LineJoin='Round'
        $g.FillRectangle($ink,0,12,64,40)
        $g.FillRectangle($ink,12,0,40,64)
        foreach($x in 0,40){foreach($y in 0,40){$g.FillEllipse($ink,$x,$y,24,24)}}
        $g.DrawLines($pen,[Drawing.Point[]]@([Drawing.Point]::new(10,26),[Drawing.Point]::new(32,12),[Drawing.Point]::new(54,26)))
        foreach($x in 17,27,37,47){$g.DrawLine($pen,$x,29,$x,44)}
        $g.DrawLine($pen,11,51,53,51)
        $stream=[IO.MemoryStream]::new()
        $bmp.Save($stream,[Drawing.Imaging.ImageFormat]::Png)
        $writer=[IO.BinaryWriter]::new([IO.File]::Create($ico))
        try{
            $writer.Write([byte[]]@(0,0,1,0,1,0,64,64,0,0,1,0,32,0))
            $writer.Write([int]$stream.Length)
            $writer.Write([int]22)
            $writer.Write($stream.ToArray())
        }finally{$writer.Dispose();$stream.Dispose();$bmp.Dispose();$g.Dispose();$pen.Dispose();$ink.Dispose()}
        $wpf=Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'WPF'
        & $compiler /nologo "/win32icon:$ico" /target:winexe /optimize+ /platform:anycpu /r:System.Web.Extensions.dll /r:System.Security.dll "/r:$wpf\WindowsBase.dll" "/r:$wpf\PresentationFramework.dll" "/r:$wpf\PresentationCore.dll" /r:System.Xaml.dll /r:Microsoft.CSharp.dll "/out:$exe" $temp
        if($LASTEXITCODE -ne 0){throw 'Build failed'}
    }finally{if(Test-Path -LiteralPath ($temp+'.ico')){Remove-Item -LiteralPath ($temp+'.ico')};if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp}}
}
if(!$BuildOnly){
    if($Check){$p=Start-Process -FilePath $exe -ArgumentList '--check' -PassThru -Wait -WindowStyle Hidden;exit $p.ExitCode}
    else { Start-Process -FilePath $exe }
}
