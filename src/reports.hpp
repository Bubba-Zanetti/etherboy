#pragma once
#include <commdlg.h>
#include <richedit.h>
#pragma comment(lib,"Comdlg32.lib")

namespace ether {
inline std::wstring hostReport(const Monitor& m,const Mac* only=nullptr){
    std::wostringstream out;
    const auto& graph=m.total;
    out<<L"EtherBoy — Host Report\r\n"<<m.adapterName<<L"\r\n\r\n";
    if(only && !graph.hosts.count(*only)){
        out<<m.names.label(*only)<<L"    "<<macName(*only)<<L"    "<<m.names.ip(*only,true)
            <<L"\r\nNo captured traffic for this host in the current session.\r\n";
    }
    for(const auto& h:graph.hosts){
        if(only && *only!=h.first)continue;
        out<<m.names.label(h.first)<<L"    "<<macName(h.first)<<L"    "<<m.names.ip(h.first,true)<<L"\r\n";
        out<<L"Sent: "<<h.second.sent.bytes<<L" bytes / "<<h.second.sent.packets<<L" packets    Received: "
           <<h.second.received.bytes<<L" bytes / "<<h.second.received.packets<<L" packets\r\n";
        for(const auto& l:graph.links){
            bool first=l.first.first==h.first;
            if(!first && l.first.second!=h.first)continue;
            out<<L"  "<<m.names.label(first?l.first.second:l.first.first)<<L"\r\n";
            for(size_t i=0;i<l.second.protocol.size();++i){
                const auto& all=l.second.protocol[i];if(!all.packets)continue;
                const auto [s,r]=l.second.trafficFrom(i,first,l.first.first==l.first.second);
                out<<L"    "<<protocols[i]<<L"    Sent "<<s.bytes<<L" B / "<<s.packets<<L" pkt    Received "
                   <<r.bytes<<L" B / "<<r.packets<<L" pkt\r\n";
            }
        }
        out<<L"\r\n";
    }
    return out.str();
}
inline std::wstring statsReport(const Monitor& m){
    std::wostringstream out;out<<L"EtherBoy — Statistics Report\r\n"<<m.adapterName<<L"\r\n";
    if(m.rates)out<<L"Bytes/sec: "<<number(m.byteRate)<<L"    Packets/sec: "<<number(m.packetRate)<<L"\r\n";
    if(m.elapsedLoad)out<<L"Average load: "<<number(m.weighted/static_cast<double>(m.elapsedLoad),2)<<L"%    Peak load: "<<number(m.peak,2)<<L"%\r\n";
    out<<L"\r\nAlarm counts\r\n";
    for(size_t i=0;i<m.alarms.size();++i)out<<Monitor::alarmLabels[i]<<L": "<<m.alarms[i].count<<L"\r\n";
    for(UINT id:{170u,171u,173u,174u}){
        out<<L"\r\n"<<(id==170?L"Top Senders":id==171?L"Top Receivers":id==173?L"Top Links":L"Protocol List")<<L"\r\n";
        for(const auto& r:summaryRows(m.total,id,m.bytes,m.names))
            out<<r.name<<L"    "<<r.traffic.bytes<<L" bytes    "<<r.traffic.packets<<L" packets\r\n";
    }
    return out.str();
}
inline std::wstring alarmReport(const Monitor& m,bool countsOnly){
    std::wostringstream out;
    out<<L"EtherBoy — "<<(countsOnly?L"Alarm Counts":L"Alarm History")<<L"\r\n"<<m.adapterName<<L"\r\n\r\n";
    if(countsOnly){
        for(size_t i=0;i<m.alarms.size();++i)out<<Monitor::alarmLabels[i]<<L": "<<m.alarms[i].count<<L"\r\n";
    }else{
        for(const auto& event:m.alarmEvents)out<<event<<L"\r\n";
        if(m.alarmEvents.empty())out<<L"No threshold crossings in this session.\r\n";
    }
    return out.str();
}
struct ReportData {
    std::wstring text;
    FINDREPLACE search{};
    wchar_t needle[128]{};
    HWND find{};
};
inline std::string utf8(const std::wstring& text){
    int len=WideCharToMultiByte(CP_UTF8,0,text.data(),static_cast<int>(text.size()),nullptr,0,nullptr,nullptr);
    std::string s(len,' ');
    WideCharToMultiByte(CP_UTF8,0,text.data(),static_cast<int>(text.size()),s.data(),len,nullptr,nullptr);return s;
}
inline DWORD CALLBACK writeRtf(DWORD_PTR cookie,LPBYTE bytes,LONG size,LONG* written){
    auto& out=*reinterpret_cast<std::string*>(cookie);out.append(reinterpret_cast<char*>(bytes),size);*written=size;return 0;
}
inline void exportReport(HWND w,const ReportData& d){
    wchar_t filename[MAX_PATH]{};OPENFILENAME file{sizeof(file)};
    file.hwndOwner=w;file.lpstrFilter=L"Text (*.txt)\0*.txt\0HTML (*.html)\0*.html\0Rich Text (*.rtf)\0*.rtf\0";
    file.lpstrFile=filename;file.nMaxFile=MAX_PATH;file.Flags=OFN_OVERWRITEPROMPT|OFN_PATHMUSTEXIST;
    file.lpstrDefExt=L"txt";
    if(!GetSaveFileName(&file))return;
    std::string bytes;
    if(file.nFilterIndex==3){
        EDITSTREAM stream{reinterpret_cast<DWORD_PTR>(&bytes),0,writeRtf};
        SendMessage(GetDlgItem(w,1),EM_STREAMOUT,SF_RTF,reinterpret_cast<LPARAM>(&stream));
        if(stream.dwError){MessageBox(w,L"Could not format the report.",L"EtherBoy",MB_ICONERROR);return;}
    }else if(file.nFilterIndex==2){
        bytes="<!doctype html><meta charset=UTF-8><title>EtherBoy Report</title><pre>";
        for(char c:utf8(d.text))if(c=='&')bytes+="&amp;";else if(c=='<')bytes+="&lt;";else if(c=='>')bytes+="&gt;";else bytes+=c;
        bytes+="</pre>";
    }else bytes=utf8(d.text);
    wchar_t tmp[MAX_PATH]{};
    auto parent=std::filesystem::path(filename).parent_path();
    bool saved=false;
    if(GetTempFileName(parent.c_str(),L"ebr",0,tmp)){
        std::ofstream out(tmp,std::ios::binary);out.write(bytes.data(),bytes.size());out.close();
        saved=out.good() && MoveFileEx(tmp,filename,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH);
        if(!saved)DeleteFile(tmp);
    }
    if(!saved)MessageBox(w,L"The report could not be saved.",L"EtherBoy",MB_ICONERROR);
}
inline void printReport(HWND w){
    PRINTDLG pd{sizeof(pd)};pd.hwndOwner=w;pd.Flags=PD_RETURNDC|PD_NOPAGENUMS|PD_NOSELECTION|PD_USEDEVMODECOPIESANDCOLLATE;
    if(!PrintDlg(&pd))return;
    HDC dc=pd.hDC;HWND edit=GetDlgItem(w,1);
    FORMATRANGE range{};range.hdc=range.hdcTarget=dc;
    range.rcPage={0,0,MulDiv(GetDeviceCaps(dc,HORZRES),1440,GetDeviceCaps(dc,LOGPIXELSX)),
        MulDiv(GetDeviceCaps(dc,VERTRES),1440,GetDeviceCaps(dc,LOGPIXELSY))};
    range.rc=range.rcPage;InflateRect(&range.rc,-360,-360);
    GETTEXTLENGTHEX length{GTL_NUMCHARS,1200};
    LONG end=static_cast<LONG>(SendMessage(edit,EM_GETTEXTLENGTHEX,reinterpret_cast<WPARAM>(&length),0));
    range.chrg={0,end};DOCINFO doc{sizeof(doc),L"EtherBoy Report"};
    bool started=StartDoc(dc,&doc)>0,ok=started;
    while(ok && range.chrg.cpMin<end){
        if(StartPage(dc)<=0){ok=false;break;}
        LONG next=static_cast<LONG>(SendMessage(edit,EM_FORMATRANGE,TRUE,reinterpret_cast<LPARAM>(&range)));
        ok=next>range.chrg.cpMin && EndPage(dc)>0;range.chrg.cpMin=next;
    }
    SendMessage(edit,EM_FORMATRANGE,FALSE,0);
    if(started){if(ok)ok=EndDoc(dc)>0;else AbortDoc(dc);}
    DeleteDC(dc);if(pd.hDevMode)GlobalFree(pd.hDevMode);if(pd.hDevNames)GlobalFree(pd.hDevNames);
    if(!ok)MessageBox(w,L"Printing did not complete.",L"EtherBoy",MB_ICONERROR);
}
inline LRESULT CALLBACK reportFrame(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    auto d=reinterpret_cast<ReportData*>(GetWindowLongPtr(w,GWLP_USERDATA));
    static UINT findMsg=RegisterWindowMessage(FINDMSGSTRING);
    if(msg==WM_CREATE){
        auto cs=reinterpret_cast<CREATESTRUCT*>(lp);d=static_cast<ReportData*>(cs->lpCreateParams);
        SetWindowLongPtr(w,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(d));
        HWND edit=CreateWindowEx(WS_EX_CLIENTEDGE,MSFTEDIT_CLASS,L"",WS_CHILD|WS_VISIBLE|WS_VSCROLL|WS_HSCROLL|
            ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|ES_AUTOHSCROLL,0,0,0,0,w,reinterpret_cast<HMENU>(1),cs->hInstance,nullptr);
        if(!edit)return -1;
        SendMessage(edit,EM_EXLIMITTEXT,0,0x7fffffff);SetWindowText(edit,d->text.c_str());return 0;
    }
    HWND edit=GetDlgItem(w,1);
    if(msg==WM_SIZE){MoveWindow(edit,0,0,LOWORD(lp),HIWORD(lp),TRUE);return 0;}
    if(msg==WM_COMMAND){
        switch(LOWORD(wp)){
        case 10001:exportReport(w,*d);break;
        case 10000:printReport(w);break;
        case 10005:DestroyWindow(w);break;
        case 10003:SendMessage(edit,EM_SETSEL,0,-1);break;
        case 10002:SendMessage(edit,WM_COPY,0,0);break;
        case 10004:
            if(d->find)SetForegroundWindow(d->find);
            else{d->search.lStructSize=sizeof(FINDREPLACE);d->search.hwndOwner=w;d->search.lpstrFindWhat=d->needle;
                d->search.wFindWhatLen=128;d->search.Flags=FR_DOWN|FR_HIDEUPDOWN;d->find=FindText(&d->search);}
            break;
        }
        return 0;
    }
    if(msg==findMsg && d){
        if(d->search.Flags&FR_DIALOGTERM)d->find=nullptr;
        else{
            CHARRANGE sel{};SendMessage(edit,EM_EXGETSEL,0,reinterpret_cast<LPARAM>(&sel));
            FINDTEXTEXW query{{sel.cpMax,-1},d->needle,{}};
            WPARAM flags=FR_DOWN|(d->search.Flags&(FR_MATCHCASE|FR_WHOLEWORD));
            auto found=SendMessage(edit,EM_FINDTEXTEXW,flags,reinterpret_cast<LPARAM>(&query));
            if(found<0){query.chrg={0,sel.cpMax};found=SendMessage(edit,EM_FINDTEXTEXW,flags,reinterpret_cast<LPARAM>(&query));}
            if(found>=0){SendMessage(edit,EM_EXSETSEL,0,reinterpret_cast<LPARAM>(&query.chrgText));SendMessage(edit,EM_SCROLLCARET,0,0);}
            else MessageBeep(MB_ICONINFORMATION);
        }
        return 0;
    }
    if(msg==WM_NCDESTROY){SetWindowLongPtr(w,GWLP_USERDATA,0);delete d;}
    return DefWindowProc(w,msg,wp,lp);
}
inline HWND report(HWND parent,const wchar_t* caption,std::wstring text,bool visible=true){
    static HMODULE rich=LoadLibraryEx(L"Msftedit.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(!rich){MessageBox(parent,L"Windows Rich Edit is unavailable.",L"EtherBoy",MB_ICONERROR);return nullptr;}
    WNDCLASS wc{};wc.lpszClassName=L"EtherBoyReport";wc.lpfnWndProc=reportFrame;wc.hInstance=GetModuleHandle(nullptr);
    wc.hCursor=LoadCursor(nullptr,IDC_ARROW);wc.lpszMenuName=L"REPORT";RegisterClass(&wc);
    auto d=new ReportData{};d->text=std::move(text);
    return CreateWindow(wc.lpszClassName,caption,WS_OVERLAPPEDWINDOW|(visible?WS_VISIBLE:0),CW_USEDEFAULT,CW_USEDEFAULT,
        800,480,parent,nullptr,wc.hInstance,d);
}
}
