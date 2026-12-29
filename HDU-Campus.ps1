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
[assembly: System.Reflection.AssemblyVersion("1.0.1.0")]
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
        if((err+" "+success+" "+msg).Contains("already_online"))return "already";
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
    static int Run(string[] once=null) {
        verified=false; submitted=false; detail=""; stage="查询在线状态";
        using(var m=new Mutex(false,@"Local\HDUCampus-"+Sid)){
            try { if(!m.WaitOne(0)){report="另一次检查仍在运行，未重复提交。";return 8;} }catch(AbandonedMutexException){}
            try{
                string state="unknown";
                for(int n=0;n<3;n++){
                    try{state=Status(Probe());}catch(WebException){}
                    if(state!="unknown")break;
                    if(n<2)Thread.Sleep(2500);
                }
                if(state=="online")return Report(0,"当前已在线，本次没有验证密码。"+(File.Exists(Hold)?"自动重试已暂停。":""));
                if(state!="offline")return Report(5,"学校未返回明确的在线状态，未提交密码。");
                if(once==null&&!File.Exists(Cred))return Report(2,"未保存账号密码，无法自动登录。");
                if(once==null&&File.Exists(Hold))return Report(3,"上次认证未通过或未收到结果，已暂停提交。请核对后重新填写。");
                stage="读取本机加密配置";
                var secret=once??Load();
                string answer=Authenticate(secret[0],secret[1],once==null);
                if(answer=="credentials")return Report(3,"学校拒绝了这组账号和密码"+detail+"。请核对后重新填写。");
                if(answer=="already"){if(once==null)File.Delete(Hold);return Report(4,"学校提示已经在线，无法判断密码是否正确。");}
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
                            if(once==null) File.WriteAllLines(ProofFile,new[]{FileVersionInfoMarker(Cred),DateTime.Now.ToString("MM-dd HH:mm")});
                            return Report(0,"账号和密码验证通过。已确认本机使用该账号在线。");
                        }
                    } catch(Exception){}
                }
                return Report(4,"学校已接受本次认证，但还未确认本机使用该账号在线。");
            }catch(Exception e){
                return Report(6,stage+"失败（"+e.GetType().Name+"）。"+(submitted?(once==null?"未取得明确结果，已暂停重试。":"未取得明确结果。"):"尚未提交密码。"));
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
            string tint=ok?"#72E4CA":down?"#FFD39B":"#A5B4C9";
            Find<System.Windows.Shapes.Ellipse>("Dot").Fill=ColorOf(tint);
            Find<TextBlock>("Network").Foreground=ColorOf(tint);
            Find<Canvas>("Signal").Opacity=ok?1:.42;
            next.Text=due>DateTime.Now?"下次检查  "+due.ToString("HH:mm"):due==DateTime.MinValue?"整点检查未开启":"等待整点检查";
            if(value=="unknown") next.Text="请检查校园网连接后重试";
        }
        void Sync(){
            if(!ready){go.Content=busy?"正在检查…":"重新读取设置";return;}
            userHint.Visibility=user.Text.Length==0?Visibility.Visible:Visibility.Collapsed;
            passHint.Visibility=pass.Password.Length==0?Visibility.Visible:Visibility.Collapsed;
            passHint.Text=UsingStored?"••••••••":"请输入校园网密码";
            bool changed=hadSaved!=SaveOn||hadStartup!=BootOn;
            editing=pass.Password.Length>0||user.Text.Trim()!=original;
            go.Content=busy?"正在检查…":changed||editing?(SaveOn?"保存并检查":hadSaved?"应用设置":editing?"登录校园网":"应用设置"):current=="offline"?(UsingStored?"重新认证":"登录校园网"):"立即检查";
            if(!busy){
                proof.Text=editing?(SaveOn?"新密码尚未验证":"仅本次使用 · 不保存密码"):hadSaved&&!SaveOn?"应用后将清除已保存的凭据":LastProof();
                proof.Foreground=ColorOf(proof.Text.Contains("通过")?"#72E4CA":File.Exists(Hold)?"#FFD39B":"#B9C6DB");
            }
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
        async void Submit(object sender,RoutedEventArgs e){
            if(busy)return;
            if(!ready){Open(null,null);return;}
            if(current=="offline"&&!UsingStored&&!editing&&!SaveOn&&!hadSaved&&BootOn==hadStartup){proof.Text="请先输入校园网账号和密码";user.Focus();return;}
            string name=user.Text.Trim(),pw=pass.Password;
            bool keep=SaveOn,boot=BootOn,change=hadSaved!=keep||hadStartup!=boot;
            bool fresh=pw.Length!=0, use=UsingStored&&keep;
            if((fresh||keep||editing)&&!Regex.IsMatch(name,@"^[a-zA-Z0-9._@+-]{1,100}$")){
                proof.Text="请核对校园网账号";user.Focus();return;
            }
            if((keep&&!use&&!fresh)||(editing&&!fresh)){
                proof.Text="请输入校园网密码";pass.Focus();return;
            }
            if(!keep&&hadSaved&&!Ask("应用后将删除本机保存的校园网账号和密码。整点检查仍会运行，掉线后需要手动登录。继续吗？"))return;
            if(!keep&&boot&&!hadStartup&&!hadSaved&&!Ask("未保存账号密码时，开机只能静默检查网络，无法自动登录。继续吗？"))return;
            Busy(true);
            try{
                Apply(name,pw,keep,boot,change);
                string[] once=(!keep&&fresh)?new string[]{name,pw}:null;
                ReadSettings();
                int result=await Task.Run(()=>Run(once));
                string outcome=report;
                if(!IsVisible)return;
                if(result==0)Network("online");else Network(await Lookup());
                Busy(false);
                if(result==0&&verified){
                    proof.Text=keep?LastProof():"本次验证通过 · 未保存";
                    proof.Foreground=ColorOf("#72E4CA");
                }else if(result==0){
                    if(fresh)Tell(keep?"当前已在线。新密码已加密保存，掉线后才会验证。":"当前已在线，未提交或保存这组账号密码。");
                    else if(!change)Tell("校园网已在线，本次没有重复提交密码。");
                }else if(result==2){proof.Text="未保存密码，请输入后登录";user.Focus();}
                else Tell(outcome);
            }catch(Exception ex){
                Network("unknown");Tell("设置或检查未完成，请核对任务计划程序和本机配置。\n"+ex.GetType().Name);
                try{ReadSettings();}catch{ready=false;}
            }finally{if(busy) Busy(false);}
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
            Background=ColorOf("#101827");
            double scale=Math.Min(1,Math.Min((SystemParameters.WorkArea.Height-12)/584,(SystemParameters.WorkArea.Width-12)/496));
            Width=496*scale;Height=584*scale;
            sheet=(Canvas)XamlReader.Parse(Markup);
            Content=new Viewbox{Child=sheet,Stretch=Stretch.Uniform};
            user=Find<TextBox>("User");pass=Find<PasswordBox>("Pass");
            go=Find<Button>("Go");updates=Find<Button>("Updates");
            state=Find<TextBlock>("State");next=Find<TextBlock>("Next");proof=Find<TextBlock>("Proof");
            remember=Find<CheckBox>("Remember");startup=Find<CheckBox>("Startup");
            userHint=Find<TextBlock>("UserHint");passHint=Find<TextBlock>("PassHint");
            remember.ToolTip="应用后由当前 Windows 账户加密保存，关闭此项将清除已保存的凭据。";
            startup.ToolTip="登录 Windows 后静默检查一次。整点检查独立运行，自动认证需要保存密码。";
            pass.ToolTip="输入新密码可替换保存的密码";
            updates.ToolTip="从 GitHub 正式发布页检查更新";
            Find<Border>("Drag").MouseLeftButtonDown+=delegate{DragMove();};
            Find<Button>("Min").Click+=delegate{WindowState=WindowState.Minimized;};
            Find<Button>("Close").Click+=delegate{Close();};
            Closing+=delegate(object obj,System.ComponentModel.CancelEventArgs ev){if(busy&&ready&&submitted)ev.Cancel=true;};
            user.TextChanged+=delegate{Sync();};pass.PasswordChanged+=delegate{Sync();};
            remember.Click+=delegate{Sync();};startup.Click+=delegate{Sync();};
            go.Click+=Submit;updates.Click+=Update;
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
    const string Markup=@"<Canvas xmlns=""http://schemas.microsoft.com/winfx/2006/xaml/presentation"" xmlns:x=""http://schemas.microsoft.com/winfx/2006/xaml"" Width=""496"" Height=""584"" Background=""#101827"" TextElement.FontFamily=""Microsoft YaHei UI, Microsoft YaHei, Segoe UI"" TextElement.FontSize=""14"" TextElement.Foreground=""#F1F6FF"" TextOptions.TextFormattingMode=""Display"" UseLayoutRounding=""True"">
<Canvas.Resources>
<Style TargetType=""Button"">
<Setter Property=""Cursor"" Value=""Hand""/>
<Setter Property=""Background"" Value=""Transparent""/>
<Setter Property=""Foreground"" Value=""#A5B4C9""/>
<Setter Property=""Template"">
<Setter.Value>
<ControlTemplate TargetType=""Button"">
<Grid>
<Border CornerRadius=""11"" Background=""{TemplateBinding Background}""/>
<Border x:Name=""hover"" CornerRadius=""10""/>
<ContentPresenter HorizontalAlignment=""Center"" VerticalAlignment=""Center""/>
</Grid>
<ControlTemplate.Triggers>
<Trigger Property=""IsMouseOver"" Value=""True"">
<Setter TargetName=""hover"" Property=""Background"" Value=""#228492AA""/>
</Trigger>
<Trigger Property=""IsPressed"" Value=""True"">
<Setter TargetName=""hover"" Property=""Background"" Value=""#32000000""/>
</Trigger>
<Trigger Property=""IsKeyboardFocused"" Value=""True"">
<Setter TargetName=""hover"" Property=""BorderBrush"" Value=""#759BDE""/>
<Setter TargetName=""hover"" Property=""BorderThickness"" Value=""2""/>
</Trigger>
<Trigger Property=""IsEnabled"" Value=""False"">
<Setter Property=""Opacity"" Value="".6""/>
</Trigger>
</ControlTemplate.Triggers>
</ControlTemplate>
</Setter.Value>
</Setter>
</Style>
<Style TargetType=""CheckBox"">
<Setter Property=""Cursor"" Value=""Hand""/>
<Setter Property=""Template"">
<Setter.Value>
<ControlTemplate TargetType=""CheckBox"">
<Border x:Name=""row"" CornerRadius=""8"" Background=""Transparent"" BorderThickness=""1"">
<Grid>
<ContentPresenter VerticalAlignment=""Center""/>
<Border x:Name=""rail"" HorizontalAlignment=""Right"" Width=""42"" Height=""24"" CornerRadius=""12"" Background=""#708097"">
<Ellipse x:Name=""knob"" Fill=""White"" Width=""18"" Height=""18"" Margin=""3"" HorizontalAlignment=""Left""/>
</Border>
</Grid>
</Border>
<ControlTemplate.Triggers>
<Trigger Property=""IsChecked"" Value=""True"">
<Setter TargetName=""rail"" Property=""Background"" Value=""#72E4CA""/>
<Setter TargetName=""knob"" Property=""HorizontalAlignment"" Value=""Right""/>
<Setter TargetName=""knob"" Property=""Fill"" Value=""#101827""/>
</Trigger>
<Trigger Property=""IsKeyboardFocused"" Value=""True"">
<Setter TargetName=""row"" Property=""BorderBrush"" Value=""#72E4CA""/>
</Trigger>
<Trigger Property=""IsMouseOver"" Value=""True"">
<Setter TargetName=""row"" Property=""Background"" Value=""#168794A8""/>
</Trigger>
</ControlTemplate.Triggers>
</ControlTemplate>
</Setter.Value>
</Setter>
</Style>
<Style x:Key=""input"" TargetType=""Border"">
<Setter Property=""CornerRadius"" Value=""10""/>
<Setter Property=""Background"" Value=""#192638""/>
<Setter Property=""BorderThickness"" Value=""1""/>
<Setter Property=""BorderBrush"" Value=""#304056""/>
<Style.Triggers>
<Trigger Property=""IsKeyboardFocusWithin"" Value=""True"">
<Setter Property=""BorderBrush"" Value=""#72E4CA""/>
</Trigger>
</Style.Triggers>
</Style>
</Canvas.Resources>
<Border Canvas.Left=""0"" Canvas.Top=""0"" Width=""496"" Height=""54"" Background=""Transparent"" x:Name=""Drag""/>
<Grid Canvas.Left=""24"" Canvas.Top=""16"" Width=""23"" Height=""23"">
<Viewbox Width=""23"" Height=""23"">
<Canvas Width=""24"" Height=""24"">
<Path Data=""M2,9 L12,3 22,9 M5,10 V18 M10,10 V18 M15,10 V18 M20,10 V18 M2,21 H22"" Stroke=""#72E4CA"" StrokeThickness=""1.8"" StrokeLineJoin=""Round"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round""/>
</Canvas>
</Viewbox>
</Grid>
<TextBlock Canvas.Left=""56"" Canvas.Top=""16"" Width=""145"" Height=""28""  Text=""杭电校园网"" FontSize=""16"" Foreground=""#F1F6FF"" FontWeight=""Bold"" TextTrimming=""CharacterEllipsis""/>
<Button Canvas.Left=""284"" Canvas.Top=""10"" Width=""108"" Height=""36"" x:Name=""Updates"" TabIndex=""6"" AutomationProperties.Name=""检查更新"">
<StackPanel Orientation=""Horizontal"">
<Viewbox Width=""16"" Height=""16"">
<Canvas Width=""24"" Height=""24"">
<Path Data=""M20,10 A8.4,8.4 0 0 0 5,7 L3,10 M3,4 V10 H9 M4,14 A8.4,8.4 0 0 0 19,17 L21,14 M21,20 V14 H15"" Stroke=""#A5B4C9"" StrokeThickness=""1.8"" StrokeLineJoin=""Round"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round""/>
</Canvas>
</Viewbox>
<TextBlock Margin=""6,0,0,0"" FontSize=""13"" Text=""检查更新""/>
</StackPanel>
</Button>
<Button Canvas.Left=""402"" Canvas.Top=""10"" Width=""38"" Height=""36"" x:Name=""Min"" TabIndex=""7"" AutomationProperties.Name=""最小化"">
<Viewbox Width=""20"" Height=""20"">
<Canvas Width=""24"" Height=""24"">
<Path Data=""M5,12 H19"" Stroke=""#A5B4C9"" StrokeThickness=""1.8"" StrokeLineJoin=""Round"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round""/>
</Canvas>
</Viewbox>
</Button>
<Button Canvas.Left=""448"" Canvas.Top=""10"" Width=""38"" Height=""36"" x:Name=""Close"" TabIndex=""8"" AutomationProperties.Name=""关闭"">
<Viewbox Width=""20"" Height=""20"">
<Canvas Width=""24"" Height=""24"">
<Path Data=""M6,6 L18,18 M6,18 L18,6"" Stroke=""#A5B4C9"" StrokeThickness=""1.8"" StrokeLineJoin=""Round"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round""/>
</Canvas>
</Viewbox>
</Button>
<Border Canvas.Left=""24"" Canvas.Top=""55"" Width=""448"" Height=""1"" CornerRadius=""0"" Background=""#243147""/>
<Canvas x:Name=""Signal"" Canvas.Left=""264"" Canvas.Top=""67"" Width=""220"" Height=""150"">
<Ellipse Canvas.Left=""-42"" Canvas.Top=""-19"" Width=""298"" Height=""185"">
<Ellipse.Fill>
<RadialGradientBrush>
<GradientStop Offset=""0"" Color=""#4849D7D0""/>
<GradientStop Offset=""1"" Color=""#0049D7D0""/>
</RadialGradientBrush>
</Ellipse.Fill>
</Ellipse>
<Path Stroke=""#375B6D"" StrokeThickness=""1"" Data=""M0,90 L154,7 M12,120 L204,16 M60,135 L218,50 M0,50 L170,141 M27,21 L211,119 M84,11 L216,82""/>
<Ellipse Canvas.Left=""12"" Canvas.Top=""79"" Width=""6"" Height=""6"" Fill=""#72E4CA""/>
<Ellipse Canvas.Left=""65"" Canvas.Top=""40"" Width=""6"" Height=""6"" Fill=""#427A8A""/>
<Ellipse Canvas.Left=""51"" Canvas.Top=""101"" Width=""6"" Height=""6"" Fill=""#72E4CA""/>
<Ellipse Canvas.Left=""194"" Canvas.Top=""59"" Width=""6"" Height=""6"" Fill=""#427A8A""/>
<Ellipse Canvas.Left=""174"" Canvas.Top=""29"" Width=""6"" Height=""6"" Fill=""#72E4CA""/>
<Ellipse Canvas.Left=""170"" Canvas.Top=""95"" Width=""6"" Height=""6"" Fill=""#427A8A""/>
<Ellipse Canvas.Left=""114"" Canvas.Top=""135"" Width=""6"" Height=""6"" Fill=""#72E4CA""/>
<Path Canvas.Top=""36"" Data=""M40 50 L98 19 Q108 14 118 19 L176 50 Q187 56 176 62 L118 94 Q108 99 98 94 L40 62 Q29 56 40 50 Z"" Stroke=""#397989"" StrokeThickness=""1.3"">
<Path.Fill>
<LinearGradientBrush StartPoint=""0,0"" EndPoint="".85,1"">
<GradientStop Color=""#1A354C"" Offset=""0""/>
<GradientStop Color=""#12243B"" Offset=""1""/>
</LinearGradientBrush>
</Path.Fill>
</Path>
<Path Canvas.Top=""18"" Data=""M40 50 L98 19 Q108 14 118 19 L176 50 Q187 56 176 62 L118 94 Q108 99 98 94 L40 62 Q29 56 40 50 Z"" Stroke=""#4FBEBC"" StrokeThickness=""1.3"">
<Path.Fill>
<LinearGradientBrush StartPoint=""0,0"" EndPoint="".85,1"">
<GradientStop Color=""#295F77"" Offset=""0""/>
<GradientStop Color=""#123C56"" Offset=""1""/>
</LinearGradientBrush>
</Path.Fill>
</Path>
<Path Canvas.Top=""0"" Data=""M40 50 L98 19 Q108 14 118 19 L176 50 Q187 56 176 62 L118 94 Q108 99 98 94 L40 62 Q29 56 40 50 Z"" Stroke=""#9DF9E5"" StrokeThickness=""1.3"">
<Path.Fill>
<LinearGradientBrush StartPoint=""0,0"" EndPoint="".85,1"">
<GradientStop Color=""#79EAD2"" Offset=""0""/>
<GradientStop Color=""#148D91"" Offset=""1""/>
</LinearGradientBrush>
</Path.Fill>
</Path>
<Path Data=""M73,48 Q108,24 143,48 M85,57 Q108,41 131,57 M98,66 Q108,59 118,66"" Stroke=""#EAFFFC"" StrokeThickness=""5"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round"" />
<Ellipse Canvas.Left=""104"" Canvas.Top=""71"" Width=""8"" Height=""6"" Fill=""#EAFFFC""/>
</Canvas>
<Ellipse x:Name=""Dot"" Canvas.Left=""32"" Canvas.Top=""91"" Width=""9"" Height=""9"" Fill=""#72E4CA""/>
<TextBlock Canvas.Left=""50"" Canvas.Top=""84"" Width=""164"" Height=""23"" x:Name=""Network"" Text=""i-HDU"" FontSize=""15"" Foreground=""#72E4CA"" FontWeight=""Bold"" TextTrimming=""CharacterEllipsis""/>
<TextBlock Canvas.Left=""29"" Canvas.Top=""111"" Width=""251"" Height=""48"" x:Name=""State"" Text=""正在检查…"" FontSize=""30"" Foreground=""#F1F6FF"" FontWeight=""Bold"" TextTrimming=""CharacterEllipsis""/>
<Grid Canvas.Left=""31"" Canvas.Top=""170"" Width=""17"" Height=""17"">
<Viewbox Width=""17"" Height=""17"">
<Canvas Width=""24"" Height=""24"">
<Path Data=""M21,12 A9,9 0 1 0 3,12 A9,9 0 1 0 21,12 M12,7 V12 L16,14"" Stroke=""#A5B4C9"" StrokeThickness=""1.8"" StrokeLineJoin=""Round"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round""/>
</Canvas>
</Viewbox>
</Grid>
<TextBlock Canvas.Left=""56"" Canvas.Top=""168"" Width=""221"" Height=""24"" x:Name=""Next"" Text=""正在查询状态"" FontSize=""14"" Foreground=""#A5B4C9"" FontWeight=""Normal"" TextTrimming=""CharacterEllipsis""/>
<Border Canvas.Left=""30"" Canvas.Top=""222"" Width=""436"" Height=""1"" CornerRadius=""0"" Background=""#263449""/>
<TextBlock Canvas.Left=""31"" Canvas.Top=""244"" Width=""150"" Height=""25""  Text=""校园网账号"" FontSize=""14"" Foreground=""#F1F6FF"" FontWeight=""Bold"" TextTrimming=""CharacterEllipsis""/>
<TextBlock Canvas.Left=""180"" Canvas.Top=""244"" Width=""284"" Height=""26"" x:Name=""Proof"" TextAlignment=""Right"" Foreground=""#72E4CA"" Text=""正在读取设置"" FontSize=""13""/>
<Border Canvas.Left=""30"" Canvas.Top=""276"" Width=""436"" Height=""48"" Style=""{StaticResource input}"">
<Grid>
<Grid Width=""22"" Margin=""13,0,0,0"" HorizontalAlignment=""Left"">
<Viewbox Width=""20"" Height=""20"">
<Canvas Width=""24"" Height=""24"">
<Path Data=""M4,20 C4,13 20,13 20,20 M16,7 A4,4 0 1 1 8,7 A4,4 0 1 1 16,7"" Stroke=""#A5B4C9"" StrokeThickness=""1.8"" StrokeLineJoin=""Round"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round""/>
</Canvas>
</Viewbox>
</Grid>
<TextBlock x:Name=""UserHint"" Text=""请输入校园网账号"" Margin=""47,0,12,0"" VerticalAlignment=""Center"" Foreground=""#A5B4C9"" IsHitTestVisible=""False"" Visibility=""Collapsed""/>
<TextBox x:Name=""User"" AutomationProperties.Name=""校园网账号"" TabIndex=""1"" FontSize=""16"" FontFamily=""Segoe UI, Microsoft YaHei UI"" VerticalContentAlignment=""Center"" MaxLength=""100"" Margin=""45,0,12,0"" Padding=""0"" BorderThickness=""0"" Background=""Transparent"" Foreground=""#F1F6FF"" CaretBrush=""#72E4CA"" Text=""""/>
</Grid>
</Border>
<Border Canvas.Left=""30"" Canvas.Top=""336"" Width=""436"" Height=""48"" Style=""{StaticResource input}"">
<Grid>
<Grid Width=""22"" Margin=""13,0,0,0"" HorizontalAlignment=""Left"">
<Viewbox Width=""20"" Height=""20"">
<Canvas Width=""24"" Height=""24"">
<Path Data=""M6,10 H18 Q20,10 20,12 V19 Q20,21 18,21 H6 Q4,21 4,19 V12 Q4,10 6,10 M7,10 V7 A5,5 0 0 1 17,7 V10 M12,14 V17"" Stroke=""#A5B4C9"" StrokeThickness=""1.8"" StrokeLineJoin=""Round"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round""/>
</Canvas>
</Viewbox>
</Grid>
<TextBlock x:Name=""PassHint"" Text=""请输入校园网密码"" Margin=""47,0,12,0"" VerticalAlignment=""Center"" Foreground=""#A5B4C9"" IsHitTestVisible=""False"" />
<PasswordBox x:Name=""Pass"" AutomationProperties.Name=""校园网密码"" TabIndex=""2"" FontSize=""16"" FontFamily=""Segoe UI, Microsoft YaHei UI"" VerticalContentAlignment=""Center"" MaxLength=""200"" Margin=""45,0,12,0"" Padding=""0"" BorderThickness=""0"" Background=""Transparent"" Foreground=""#F1F6FF"" CaretBrush=""#72E4CA"" />
</Grid>
</Border>
<CheckBox Canvas.Left=""31"" Canvas.Top=""399"" Width=""434"" Height=""46"" x:Name=""Remember"" IsChecked=""False"" TabIndex=""3"" AutomationProperties.Name=""保存账号密码"">
<StackPanel Orientation=""Horizontal"">
<Viewbox Width=""19"" Height=""19"">
<Canvas Width=""24"" Height=""24"">
<Path Data=""M12,2 L21,6 V11 Q21,18 12,22 Q3,18 3,11 V6 Z M8,12 L11,15 16,9"" Stroke=""#A5B4C9"" StrokeThickness=""1.8"" StrokeLineJoin=""Round"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round""/>
</Canvas>
</Viewbox>
<TextBlock Margin=""11,0,0,0"" Text=""保存账号密码"" Foreground=""#F1F6FF"" FontSize=""15""/>
</StackPanel>
</CheckBox>
<CheckBox Canvas.Left=""31"" Canvas.Top=""448"" Width=""434"" Height=""46"" x:Name=""Startup"" IsChecked=""False"" TabIndex=""4"" AutomationProperties.Name=""开机静默启动"">
<StackPanel Orientation=""Horizontal"">
<Viewbox Width=""19"" Height=""19"">
<Canvas Width=""24"" Height=""24"">
<Path Data=""M12,2 V12 M6,6 A9,9 0 1 0 18,6"" Stroke=""#A5B4C9"" StrokeThickness=""1.8"" StrokeLineJoin=""Round"" StrokeStartLineCap=""Round"" StrokeEndLineCap=""Round""/>
</Canvas>
</Viewbox>
<TextBlock Margin=""11,0,0,0"" Text=""开机静默启动"" Foreground=""#F1F6FF"" FontSize=""15""/>
</StackPanel>
</CheckBox>
<Button x:Name=""Go"" Canvas.Left=""30"" Canvas.Top=""508"" Width=""436"" Height=""50"" Background=""#72E4CA"" Foreground=""#101827"" FontSize=""16"" FontWeight=""Bold"" TabIndex=""5"" IsDefault=""True"" Content=""立即检查""/>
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
        $ink=[Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml('#101827'))
        $pen=[Drawing.Pen]::new([Drawing.ColorTranslator]::FromHtml('#72E4CA'),4)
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
