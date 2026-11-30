#pragma once
#include <array>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <deque>
#include <map>
#include <sstream>
#include <iomanip>
#include <optional>
#include "node-names.hpp"

namespace ether {
using Pair = std::pair<Mac,Mac>;
constexpr const wchar_t* protocols[] = {L"IPv4", L"IPv6", L"ARP", L"IPX", L"AppleTalk", L"Other"};
constexpr COLORREF colors[] = {RGB(0,255,255),RGB(255,128,255),RGB(255,255,0),RGB(0,255,64),RGB(255,64,64),RGB(190,190,190)};
struct Volume {
    Tick bytes{}, packets{};
    void add(unsigned length) { bytes += length; ++packets; }
    Tick value(bool byBytes) const { return byBytes ? bytes : packets; }
};
struct Edge {
    std::array<Volume,6> protocol{};
    std::array<Volume,6> forward{};
    Tick last{};
    std::pair<Volume,Volume> trafficFrom(size_t protocolIndex, bool fromFirst, bool sameHost) const {
        const auto sent = forward[protocolIndex];
        if (sameHost) return {sent,sent};
        const auto all = protocol[protocolIndex];
        const Volume received{all.bytes-sent.bytes,all.packets-sent.packets};
        return fromFirst ? std::make_pair(sent,received) : std::make_pair(received,sent);
    }
};
struct Host { Volume sent, received; Tick last{}; };
struct Graph {
    std::map<Mac,Host> hosts;
    std::map<Pair,Edge> links;
    void frame(const unsigned char* p, unsigned captured, unsigned length, Tick now) {
        if (captured < 14 || length < captured) return;
        Mac from{}, to{};
        std::copy_n(p, 6, to.begin());
        std::copy_n(p+6, 6, from.begin());
        unsigned pos=12, type=p[pos]*256u+p[pos+1];
        while (type==0x8100 || type==0x88a8) {
            pos+=4;
            if (pos+2>captured) return;
            type=p[pos]*256u+p[pos+1];
        }
        const unsigned proto = type==0x0800 ? 0 : type==0x86dd ? 1 : type==0x0806 ? 2 :
            type==0x8137 || type==0x8037 ? 3 : type==0x809b ? 4 : 5;
        hosts[from].sent.add(length);
        hosts[to].received.add(length);
        hosts[from].last=hosts[to].last=now;
        auto& edge=links[std::minmax(from,to)];
        edge.last=now;
        edge.protocol[proto].add(length);
        if(from<=to)edge.forward[proto].add(length);
    }
    void expire(Tick now, Tick hostAge, Tick linkAge) {
        for (auto i=hosts.begin(); i!=hosts.end();)
            if (now-i->second.last>hostAge) i=hosts.erase(i); else ++i;
        for (auto i=links.begin(); i!=links.end();)
            if (now-i->second.last>linkAge || !hosts.count(i->first.first) || !hosts.count(i->first.second))
                i=links.erase(i); else ++i;
    }
};

// Npcap's Windows ABI uses 32-bit longs in timeval on both x86 and x64.
struct PacketHeader { long sec,usec; unsigned captured,length; };
class Capture {
    HMODULE dll{};
    void* handle{};
    using Open = void* (__cdecl*)(const char*,int,int,int,char*);
    using Close = void (__cdecl*)(void*);
    using Next = int (__cdecl*)(void*,PacketHeader**,const unsigned char**);
    using Nonblock = int (__cdecl*)(void*,int,char*);
    using LinkType = int (__cdecl*)(void*);
    Close close{};
    Next next{};
    template<class T> T symbol(const char* name) {
        FARPROC raw=GetProcAddress(dll,name);
        T ptr{};
        static_assert(sizeof(ptr)==sizeof(raw));
        memcpy(&ptr,&raw,sizeof(ptr));
        return ptr;
    }
public:
    std::wstring status;
    Capture()=default;
    Capture(const Capture&)=delete;
    ~Capture(){ stop(); if(dll) FreeLibrary(dll); }
    void stop(){ if(handle) close(handle); handle=nullptr; }
    void start(const std::string& id) {
        stop();
        wchar_t sys[MAX_PATH]{};
        if (!dll && GetSystemDirectory(sys,MAX_PATH))
            dll=LoadLibraryEx((std::wstring(sys)+L"\\Npcap\\wpcap.dll").c_str(),nullptr,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!dll) { status=L"Install Npcap to display hosts and links."; return; }
        auto open=symbol<Open>("pcap_open_live");
        auto nonblock=symbol<Nonblock>("pcap_setnonblock");
        auto linkType=symbol<LinkType>("pcap_datalink");
        close=symbol<Close>("pcap_close");
        next=symbol<Next>("pcap_next_ex");
        if (!open || !close || !next || !nonblock || !linkType) { status=L"Npcap interface unavailable."; return; }
        char error[256]{};
        handle=open(("\\Device\\NPF_"+id).c_str(),96,0,10,error);
        if (!handle) { status=L"Npcap could not open this adapter."; return; }
        if (linkType(handle)!=1 || nonblock(handle,1,error)!=0) {
            stop(); status=L"Ethernet capture unavailable on this adapter."; return;
        }
        status=L"Listening for Ethernet traffic";
    }
    void poll(Graph& current,Graph& total,NodeNames& names,Tick now) {
        if(!handle) return;
        for(int i=0;i<2048;++i) {
            PacketHeader* h=nullptr;
            const unsigned char* p=nullptr;
            int result=next(handle,&h,&p);
            if(result==0) break;
            if(result!=1) { stop(); status=L"Capture interrupted. Choose an adapter to reconnect."; break; }
            current.frame(p,h->captured,h->length,now);
            total.frame(p,h->captured,h->length,now);
            names.observe(p,h->captured,now);
        }
    }
};

struct Monitor {
    Capture capture;
    NodeNames names;
    Graph dynamic,total;
    NET_LUID luid{};
    std::wstring adapterName;
    bool bytes=true,cumulative=false,baseline=false,rates=false,loadValid=false;
    Tick started{},previousTime{},elapsedLoad{};
    MIB_IF_ROW2 previous{};
    double byteRate{},packetRate{},load{},peak{},weighted{};
    struct Alarm {
        double threshold{};
        bool above=false;
        Tick count{};
    };
    std::array<Alarm,3> alarms{};
    std::array<bool,6> visibleProtocols{true,true,true,true,true,true};
    std::deque<std::wstring> alarmEvents;
    static constexpr const wchar_t* alarmLabels[]={L"KiB/sec",L"Packets/sec",L"Load %"};
    std::deque<double> history;
    std::array<HWND,7> sliders{};
    std::map<UINT,HWND> summaries;
    std::map<Mac,HWND> watches;
    double zoom=1,viewX=0.5,viewY=0.5;
    POINT dragStart{};
    int dragButton=0;
    std::array<int,7> values{5,5,10,5,30,20,10};
    void select(NET_LUID id,const std::string& name,const std::wstring& label) {
        luid=id; adapterName=label; started=GetTickCount64();
        dynamic={}; total={}; history.clear(); baseline=rates=loadValid=false;
        elapsedLoad=0; peak=weighted=0;
        for(auto& alarm:alarms){alarm.count=0;alarm.above=false;}
        alarmEvents.clear();
        names.reset();names.refresh(id,started);
        capture.start(name);
        sample(started);
    }
    void checkAlarms() {
        const double valuesNow[]={byteRate/1024,packetRate,load};
        const bool available[]={rates,rates,loadValid};
        for(size_t i=0;i<alarms.size();++i){
            auto& alarm=alarms[i];
            if(!available[i])continue;
            bool above=alarm.threshold>0 && valuesNow[i]>=alarm.threshold;
            if(above && !alarm.above){
                ++alarm.count;
                SYSTEMTIME t{};GetLocalTime(&t);
                wchar_t event[140]{};
                swprintf_s(event,L"%04u-%02u-%02u %02u:%02u:%02u    %ls    %.2f (threshold %.2f)",
                    t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,alarmLabels[i],valuesNow[i],alarm.threshold);
                alarmEvents.emplace_back(event);
                if(alarmEvents.size()>1000)alarmEvents.pop_front();
            }
            alarm.above=above;
        }
    }
    void sample(Tick now) {
        MIB_IF_ROW2 row{};
        row.InterfaceLuid=luid;
        if (!luid.Value || GetIfEntry2(&row)!=NO_ERROR || row.OperStatus!=IfOperStatusUp) {
            baseline=rates=loadValid=false; return;
        }
        if (baseline && now-previousTime<900) return;
        rates=baseline && row.InOctets>=previous.InOctets && row.OutOctets>=previous.OutOctets &&
            row.InUcastPkts>=previous.InUcastPkts && row.OutUcastPkts>=previous.OutUcastPkts &&
            row.InNUcastPkts>=previous.InNUcastPkts && row.OutNUcastPkts>=previous.OutNUcastPkts;
        loadValid=false;
        if(rates) {
            const Tick ms=now-previousTime;
            double scale=1000.0/static_cast<double>(ms);
            const double rx=static_cast<double>(row.InOctets-previous.InOctets)*scale;
            const double tx=static_cast<double>(row.OutOctets-previous.OutOctets)*scale;
            byteRate=rx+tx;
            packetRate=static_cast<double>((row.InUcastPkts-previous.InUcastPkts)+(row.OutUcastPkts-previous.OutUcastPkts)+
                (row.InNUcastPkts-previous.InNUcastPkts)+(row.OutNUcastPkts-previous.OutNUcastPkts))*scale;
            if(row.ReceiveLinkSpeed && row.TransmitLinkSpeed &&
                row.ReceiveLinkSpeed!=ULLONG_MAX && row.TransmitLinkSpeed!=ULLONG_MAX) {
                load=800.0*(std::max)(rx/static_cast<double>(row.ReceiveLinkSpeed),tx/static_cast<double>(row.TransmitLinkSpeed));
                loadValid=true; peak=(std::max)(peak,load); weighted+=load*static_cast<double>(ms); elapsedLoad+=ms;
            }
        }
        history.push_back(loadValid ? load : -1.0);
        if(history.size()>100) history.pop_front();
        checkAlarms();
        previous=row; previousTime=now; baseline=true;
    }
    void tick(Tick now) {
        capture.poll(dynamic,total,names,now);
        names.refresh(luid,now);
        names.resolve(now);
        dynamic.expire(now,1000ull*values[4],1000ull*values[5]);
        sample(now);
    }
};

struct SummaryRow {
    std::wstring name;
    Volume traffic;
    std::optional<Pair> endpoints{};
};
inline std::vector<SummaryRow> summaryRows(const Graph& graph,UINT command,bool bytes,const NodeNames& names) {
    std::vector<SummaryRow> rows;
    if(command==170 || command==171) {
        for(const auto& h:graph.hosts) {
            auto v=command==170?h.second.sent:h.second.received;
            if(v.packets) rows.push_back({names.label(h.first),v,Pair{h.first,h.first}});
        }
    } else {
        std::array<Volume,6> protocolsTotal{};
        for(const auto& l:graph.links) {
            Volume link{};
            for(size_t i=0;i<protocolsTotal.size();++i) {
                const auto& v=l.second.protocol[i];
                link.bytes+=v.bytes; link.packets+=v.packets;
                protocolsTotal[i].bytes+=v.bytes; protocolsTotal[i].packets+=v.packets;
            }
            if(command==173) rows.push_back({names.label(l.first.first)+L"  –  "+names.label(l.first.second),link,l.first});
        }
        if(command==174) for(size_t i=0;i<protocolsTotal.size();++i)
            if(protocolsTotal[i].packets) rows.push_back({protocols[i],protocolsTotal[i]});
    }
    std::sort(rows.begin(),rows.end(),[bytes](const SummaryRow& a,const SummaryRow& b){
        auto x=a.traffic.value(bytes),y=b.traffic.value(bytes);
        return x==y?a.name<b.name:x>y;
    });
    return rows;
}

inline HWND showWatch(HWND owner,Monitor& monitor,const Mac& host,bool visible=true);

struct SummaryView {
    Monitor& monitor;
    UINT command;
    std::vector<SummaryRow> rows;
};
inline constexpr int watchSelectionCommand=2;

inline LRESULT CALLBACK summaryFrame(HWND w,UINT msg,WPARAM wp,LPARAM lp) {
    auto view=reinterpret_cast<SummaryView*>(GetWindowLongPtr(w,GWLP_USERDATA));
    if(msg==WM_CREATE){
        const auto& requested=*static_cast<SummaryView*>(reinterpret_cast<CREATESTRUCT*>(lp)->lpCreateParams);
        view=new SummaryView{requested.monitor,requested.command,{}};
        SetWindowLongPtr(w,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(view));
        HWND list=CreateWindowEx(WS_EX_CLIENTEDGE,WC_LISTVIEW,L"",WS_VISIBLE|WS_CHILD|LVS_REPORT|LVS_SINGLESEL,
            0,0,0,0,w,reinterpret_cast<HMENU>(1),GetModuleHandle(nullptr),nullptr);
        if(!list)return -1;
        ListView_SetExtendedListViewStyle(list,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER);
        wchar_t counts[][12]={L"Name",L"Bytes",L"Packets"};
        for(int i=0;i<3;++i){
            LVCOLUMN col{};col.mask=LVCF_TEXT|LVCF_WIDTH;col.pszText=counts[i];col.cx=i==0?295:102;
            ListView_InsertColumn(list,i,&col);
        }
        if(view->command!=174 && !CreateWindow(L"BUTTON",L"Watch Host...",WS_VISIBLE|WS_CHILD|WS_DISABLED,0,0,0,0,w,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(watchSelectionCommand)),GetModuleHandle(nullptr),nullptr))return -1;
        return 0;
    }
    if(msg==WM_SIZE && view){
        int height=HIWORD(lp);
        auto button=GetDlgItem(w,watchSelectionCommand);
        MoveWindow(GetDlgItem(w,1),0,0,LOWORD(lp),(std::max)(0,height-(button?36:0)),TRUE);
        if(button)MoveWindow(button,6,height-31,125,25,TRUE);
        return 0;
    }
    if(msg==WM_NOTIFY && view && wp==1){
        auto info=reinterpret_cast<NMHDR*>(lp);
        if(info->code==LVN_ITEMCHANGED)
            EnableWindow(GetDlgItem(w,watchSelectionCommand),ListView_GetNextItem(info->hwndFrom,-1,LVNI_SELECTED)>=0);
        if((info->code==NM_DBLCLK && reinterpret_cast<NMITEMACTIVATE*>(lp)->iItem>=0) ||
            (info->code==LVN_KEYDOWN && reinterpret_cast<NMLVKEYDOWN*>(lp)->wVKey==VK_RETURN))
            SendMessage(w,WM_COMMAND,watchSelectionCommand,0);
    }
    if(msg==WM_COMMAND && view && LOWORD(wp)==watchSelectionCommand){
        int selected=ListView_GetNextItem(GetDlgItem(w,1),-1,LVNI_SELECTED);
        if(selected<0 || static_cast<size_t>(selected)>=view->rows.size())return 0;
        auto endpoints=view->rows[selected].endpoints;
        if(!endpoints)return 0;
        Mac host=endpoints->first;
        if(endpoints->first!=endpoints->second){
            HMENU choices=CreatePopupMenu();
            if(!choices)return 0;
            AppendMenu(choices,MF_STRING,1,(L"Watch "+view->monitor.names.label(endpoints->first)+L" ("+macName(endpoints->first)+L")").c_str());
            AppendMenu(choices,MF_STRING,2,(L"Watch "+view->monitor.names.label(endpoints->second)+L" ("+macName(endpoints->second)+L")").c_str());
            RECT button{};
            GetWindowRect(GetDlgItem(w,watchSelectionCommand),&button);
            auto choice=TrackPopupMenu(choices,TPM_RETURNCMD|TPM_NONOTIFY,button.left,button.top,0,w,nullptr);
            DestroyMenu(choices);
            if(!choice)return 0;
            host=choice==1?endpoints->first:endpoints->second;
        }
        showWatch(GetWindow(w,GW_OWNER),view->monitor,host,IsWindowVisible(w)!=FALSE);
        return 0;
    }
    if(msg==WM_NCDESTROY){
        SetWindowLongPtr(w,GWLP_USERDATA,0);
        delete view;
    }
    return DefWindowProc(w,msg,wp,lp);
}
inline void refreshSummary(const Monitor& m,UINT id,HWND window) {
    auto view=reinterpret_cast<SummaryView*>(GetWindowLongPtr(window,GWLP_USERDATA));
    if(!view)return;
    auto rows=summaryRows(m.cumulative?m.total:m.dynamic,id,m.bytes,m.names);
    HWND list=GetDlgItem(window,1);
    int selected=ListView_GetNextItem(list,-1,LVNI_SELECTED);
    std::optional<Pair> endpoints;
    if(selected>=0 && static_cast<size_t>(selected)<view->rows.size())endpoints=view->rows[selected].endpoints;
    view->rows=std::move(rows);
    SendMessage(list,WM_SETREDRAW,FALSE,0);
    int count=ListView_GetItemCount(list);
    for(int i=0;i<static_cast<int>(view->rows.size());++i){
        auto& row=view->rows[i];
        if(i>=count){LVITEM it{};it.mask=LVIF_TEXT;it.iItem=i;it.pszText=row.name.data();ListView_InsertItem(list,&it);}
        else ListView_SetItemText(list,i,0,row.name.data());
        auto bytes=std::to_wstring(row.traffic.bytes),packets=std::to_wstring(row.traffic.packets);
        ListView_SetItemText(list,i,1,bytes.data());ListView_SetItemText(list,i,2,packets.data());
        if(id!=174)ListView_SetItemState(list,i,endpoints && row.endpoints==endpoints?LVIS_SELECTED|LVIS_FOCUSED:0,
            LVIS_SELECTED|LVIS_FOCUSED);
    }
    while(count>static_cast<int>(view->rows.size()))ListView_DeleteItem(list,--count);
    SendMessage(list,WM_SETREDRAW,TRUE,0);InvalidateRect(list,nullptr,FALSE);
}
inline void refreshSummaries(Monitor& m) {
    for(auto it=m.summaries.begin();it!=m.summaries.end();) {
        if(!IsWindow(it->second) || GetProp(it->second,L"EtherBoyCommand")!=ULongToHandle(it->first)) it=m.summaries.erase(it);
        else { refreshSummary(m,it->first,it->second);++it; }
    }
}
inline HWND showSummary(HWND parent,Monitor& m,UINT cmd,bool visible=true) {
    WNDCLASS wc{};wc.lpfnWndProc=summaryFrame;wc.hInstance=GetModuleHandle(nullptr);
    wc.hCursor=LoadCursor(nullptr,IDC_ARROW);wc.lpszClassName=L"EtherBoySummary";
    RegisterClass(&wc);
    auto w=m.summaries[cmd];
    if(!IsWindow(w) || GetProp(w,L"EtherBoyCommand")!=ULongToHandle(cmd)) {
        auto caption=cmd==170?L"Top Senders":cmd==171?L"Top Receivers":cmd==173?L"Top Links":L"Protocol List";
        SummaryView context{m,cmd,{}};
        w=CreateWindow(wc.lpszClassName,caption,WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,550,320,parent,nullptr,wc.hInstance,&context);
        if(!w)return nullptr;
        m.summaries[cmd]=w;
        SetProp(w,L"EtherBoyCommand",ULongToHandle(cmd));
    }
    refreshSummary(m,cmd,w);
    if(visible){ShowWindow(w,SW_SHOWNORMAL);SetForegroundWindow(w);}
    return w;
}

inline std::wstring number(double value,int digits=0) {
    std::wostringstream s; s<<std::fixed<<std::setprecision(digits)<<value; return s.str();
}
inline void label(HDC dc,int x,int y,const std::wstring& s) { TextOut(dc,x,y,s.c_str(),static_cast<int>(s.size())); }
inline void line(HDC dc,POINT a,POINT b,COLORREF color,int width=1) {
    HPEN pen=CreatePen(PS_SOLID,width,color);
    auto old=SelectObject(dc,pen); MoveToEx(dc,a.x,a.y,nullptr); LineTo(dc,b.x,b.y); SelectObject(dc,old); DeleteObject(pen);
}
inline int sidebar(int width){return (std::min)(390,(std::max)(260,width/3));}
inline RECT zoomBox(int w,int h){
    int x=w-sidebar(w)+10,y=114+7*(std::min)(34,(std::max)(24,(h-246)/7))+25;
    return {x,y,x+sidebar(w)/2-20,(std::min)(h-31,y+100)};
}
inline bool zoomMouse(HWND window,Monitor& m,UINT msg,LPARAM lp){
    RECT r{};GetClientRect(window,&r);RECT box=zoomBox(r.right,r.bottom);
    if(box.bottom<=box.top)return false;
    POINT p{static_cast<short>(LOWORD(lp)),static_cast<short>(HIWORD(lp))};
    if(msg==WM_LBUTTONDBLCLK && PtInRect(&box,p)){
        m.zoom=1;m.viewX=m.viewY=0.5;
    }else if((msg==WM_LBUTTONDOWN || msg==WM_RBUTTONDOWN) && PtInRect(&box,p)){
        m.dragStart=p;m.dragButton=msg==WM_LBUTTONDOWN?1:2;SetCapture(window);
    }else if((msg==WM_LBUTTONUP || msg==WM_RBUTTONUP) && m.dragButton){
        double w=box.right-box.left,h=box.bottom-box.top;
        double x=std::clamp((p.x-box.left)/w,0.0,1.0),y=std::clamp((p.y-box.top)/h,0.0,1.0);
        double x0=(m.dragStart.x-box.left)/w,y0=(m.dragStart.y-box.top)/h;
        if(m.dragButton==1){
            double span=(std::max)(fabs(x-x0),fabs(y-y0));
            if(span>0.025){m.zoom=(std::min)(12.0,1/span);m.viewX=(x+x0)/2;m.viewY=(y+y0)/2;}
        }else{m.viewX+=x-x0;m.viewY+=y-y0;}
        double half=0.5/m.zoom;
        m.viewX=std::clamp(m.viewX,half,1-half);m.viewY=std::clamp(m.viewY,half,1-half);
        m.dragButton=0;ReleaseCapture();
    }else return false;
    InvalidateRect(window,nullptr,FALSE);return true;
}
constexpr const wchar_t* sliderNames[]={L"Node Scale",L"Link Scale",L"Max Node Radius",L"Max Link Width",L"Node Timeout",L"Link Timeout",L"Font Scale"};
inline void position(Monitor& m,int w,int h) {
    int x=w-sidebar(w)+8, y=122;
    int step=(std::min)(34,(std::max)(24,(h-246)/7));
    for(auto slider:m.sliders){MoveWindow(slider,x,y+16,sidebar(w)/2-14,step-16,TRUE);y+=step;}
}
inline void paint(HWND window,const Monitor& m) {
    PAINTSTRUCT ps{}; HDC dest=BeginPaint(window,&ps);
    RECT r{}; GetClientRect(window,&r);
    int w=r.right,h=r.bottom;
    if(!w || !h){EndPaint(window,&ps);return;}
    HDC dc=CreateCompatibleDC(dest);
    auto bitmap=CreateCompatibleBitmap(dest,w,h); auto oldBitmap=SelectObject(dc,bitmap);
    auto oldFont=SelectObject(dc,GetStockObject(DEFAULT_GUI_FONT));
    SetBkMode(dc,TRANSPARENT);
    FillRect(dc,&r,GetSysColorBrush(COLOR_BTNFACE));
    int split=w-sidebar(w),mid=split+sidebar(w)/2;
    RECT field{0,0,split,h-24};
    HBRUSH mapBackground=CreateSolidBrush(RGB(21,33,49));
    FillRect(dc,&field,mapBackground);
    DeleteObject(mapBackground);
    int radius=(std::max)(12,(std::min)(split,h-24)/2-104);
    POINT centre{split/2+static_cast<LONG>((0.5-m.viewX)*split*m.zoom),
        (h-24)/2+static_cast<LONG>((0.5-m.viewY)*(h-24)*m.zoom)};
    radius=static_cast<int>(radius*m.zoom);
    auto clip=SaveDC(dc);
    IntersectClipRect(dc,field.left,field.top,field.right,field.bottom);
    RECT header{0,0,split,29};
    HBRUSH mapHeader=CreateSolidBrush(RGB(34,54,76));
    FillRect(dc,&header,mapHeader);
    DeleteObject(mapHeader);
    SetTextColor(dc,RGB(220,236,252));
    label(dc,12,6,L"Live Network Map");
    const auto& graph=m.cumulative?m.total:m.dynamic;
    std::map<Mac,POINT> nodes;
    size_t index=0;
    for(const auto& item:graph.hosts){
        double theta=6.283185307*static_cast<double>(index++)/static_cast<double>(graph.hosts.size());
        nodes[item.first]={centre.x+static_cast<LONG>(radius*cos(theta)),centre.y+static_cast<LONG>(radius*sin(theta))};
    }
    if(!nodes.empty()){
        HPEN orbit=CreatePen(PS_SOLID,1,RGB(64,90,119));
        auto oldPen=SelectObject(dc,orbit);
        auto oldBrush=SelectObject(dc,GetStockObject(HOLLOW_BRUSH));
        Ellipse(dc,centre.x-radius,centre.y-radius,centre.x+radius+1,centre.y+radius+1);
        SelectObject(dc,oldBrush);SelectObject(dc,oldPen);DeleteObject(orbit);
    }
    for(const auto& item:graph.links){
        const auto& counts=item.second.protocol;
        size_t best=0;
        Tick weight=0,dominant=0;
        for(size_t i=0;i<counts.size();++i){
            if(!m.visibleProtocols[i])continue;
            auto value=counts[i].value(m.bytes);
            weight+=value;
            if(value>dominant){best=i;dominant=value;}
        }
        if(!weight)continue;
        int width=(std::min)(m.values[3],1+static_cast<int>(sqrt(static_cast<double>(weight))*m.values[1]/100));
        line(dc,nodes.at(item.first.first),nodes.at(item.first.second),colors[best],width);
    }
    SetTextColor(dc,RGB(255,255,255));
    for(const auto& item:nodes){
        auto p=item.second;
        int size=(std::min)(m.values[2],2+static_cast<int>(sqrt(static_cast<double>(graph.hosts.at(item.first).sent.value(m.bytes)))*m.values[0]/100));
        auto oldBrush=SelectObject(dc,GetStockObject(WHITE_BRUSH));
        auto oldPen=SelectObject(dc,GetStockObject(NULL_PEN));
        Ellipse(dc,p.x-size,p.y-size,p.x+size,p.y+size);
        SelectObject(dc,oldPen);SelectObject(dc,oldBrush);
        auto mac=m.names.label(item.first);
        const double angle=atan2(p.y-centre.y,p.x-centre.x);
        const bool left=p.x<centre.x;
        int escapement=static_cast<int>(-angle*1800/3.141592654)+(left?1800:0);
        HFONT font=CreateFont(-m.values[6]-2,0,escapement,escapement,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,0,0,L"Arial");
        auto previousFont=SelectObject(dc,font);
        SetTextAlign(dc,(left?TA_RIGHT:TA_LEFT)|TA_BASELINE);
        label(dc,p.x+static_cast<int>((size+3)*cos(angle)),p.y+static_cast<int>((size+3)*sin(angle)),mac);
        SelectObject(dc,previousFont);DeleteObject(font);
    }
    SetTextAlign(dc,TA_LEFT|TA_TOP);
    if(nodes.empty()) {
        RECT msg{8,0,split-8,h-24};
        DrawText(dc,m.capture.status.empty()?L"Choose a network adapter":m.capture.status.c_str(),-1,&msg,DT_CENTER|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS);
    }
    RestoreDC(dc,clip);
    SetTextColor(dc,GetSysColor(COLOR_BTNTEXT));
    label(dc,split+8,4,L"Network Load");
    RECT chart{split+8,22,w-8,84}; FillRect(dc,&chart,static_cast<HBRUSH>(GetStockObject(WHITE_BRUSH)));
    for(int y=32;y<84;y+=16)line(dc,{chart.left,y},{chart.right,y},RGB(140,140,255));
    int historyIndex=100-static_cast<int>(m.history.size());
    POINT prev{}; bool have=false;
    for(double n:m.history){
        int x=chart.left+1+historyIndex++*(chart.right-chart.left-3)/99;
        POINT p{x,chart.bottom-2-static_cast<LONG>((std::min)(100.0,(std::max)(0.0,n))*0.58)};
        if(n>=0 && have) line(dc,prev,p,RGB(0,0,0),2);
        have=n>=0;prev=p;
    }
    label(dc,chart.left+3,chart.top,L"Load: "+(m.loadValid?number(m.load,2)+L"%":L"—"));
    label(dc,split+8,92,L"Controls");label(dc,mid+4,92,L"Protocol Key");
    int y=122,step=(std::min)(34,(std::max)(24,(h-246)/7));
    for(int i=0;i<7;++i){ label(dc,split+8,y,sliderNames[i]); y+=step; }
    RECT box=zoomBox(w,h);
    if(box.bottom>box.top){
        label(dc,box.left,box.top-18,L"Zoom Control");
        FillRect(dc,&box,static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
        int zw=box.right-box.left,zh=box.bottom-box.top;
        double half=0.5/m.zoom;
        RECT view{box.left+static_cast<LONG>((m.viewX-half)*zw),box.top+static_cast<LONG>((m.viewY-half)*zh),
            box.left+static_cast<LONG>((m.viewX+half)*zw),box.top+static_cast<LONG>((m.viewY+half)*zh)};
        FrameRect(dc,&view,static_cast<HBRUSH>(GetStockObject(WHITE_BRUSH)));
        for(const auto& n:nodes){
            int nx=box.left+static_cast<int>(zw*(m.viewX+(n.second.x-split/2)/(m.zoom*split)));
            int ny=box.top+static_cast<int>(zh*(m.viewY+(n.second.y-(h-24)/2)/(m.zoom*(h-24))));
            SetPixelV(dc,nx,ny,RGB(255,255,255));
        }
    }
    RECT key{mid+4,114,w-8,232};
    FillRect(dc,&key,static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
    for(int i=0;i<6;++i){
        SetTextColor(dc,m.visibleProtocols[i]?colors[i]:RGB(130,130,130));
        label(dc,mid+10,118+i*18,protocols[i]);
    }
    SetTextColor(dc,GetSysColor(COLOR_BTNTEXT));
    label(dc,mid+4,242,L"Statistics");
    Tick seconds=m.started?(GetTickCount64()-m.started)/1000:0;
    wchar_t runtime[48];swprintf_s(runtime,L"Runtime: %llu:%02llu:%02llu",seconds/3600,(seconds/60)%60,seconds%60);
    label(dc,mid+4,264,runtime);
    label(dc,mid+4,284,L"Avg Load: "+(m.elapsedLoad?number(m.weighted/static_cast<double>(m.elapsedLoad),2)+L"%":L"—"));
    label(dc,mid+4,304,L"Peak Load: "+(m.elapsedLoad?number(m.peak,2)+L"%":L"—"));
    label(dc,mid+4,324,L"Packets/sec: "+(m.rates?number(m.packetRate):L"—"));
    label(dc,mid+4,344,L"Bytes/sec: "+(m.rates?number(m.byteRate):L"—"));
    Tick alarms=0;for(const auto& a:m.alarms)alarms+=a.count;
    label(dc,mid+4,366,L"Alarms: "+std::to_wstring(alarms));
    label(dc,8,h-20,m.adapterName.empty()?L"Choose Adapter...":m.adapterName+L"   |   "+m.capture.status);
    BitBlt(dest,0,0,w,h,dc,0,0,SRCCOPY);
    SelectObject(dc,oldBitmap);SelectObject(dc,oldFont);DeleteObject(bitmap);DeleteDC(dc);EndPaint(window,&ps);
}
}
