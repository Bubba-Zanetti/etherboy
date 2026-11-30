#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <commctrl.h>
#include <string>
#include <vector>
#if defined(APP_EtherBoy)
#include "etherboy.hpp"
#include "reports.hpp"
#include "host-watch.hpp"
#include "host-list.hpp"
#endif

#if defined(APP_PacketBoy)
constexpr auto title = L"PacketBoy", menuName = L"PACKETBOY", keys = L"PBACCELERATORS";
constexpr UINT adapter = 122, quit = 135;
#elif defined(APP_EtherBoy)
constexpr auto title = L"EtherBoy", menuName = L"ETHERBOY95", keys = L"EBACCELERATORS";
constexpr UINT adapter = 202, quit = 100;
#else
constexpr auto title = L"WebBoy", menuName = L"WEBBOY", keys = L"WBACCELERATORS";
constexpr UINT adapter = 4002, quit = 4001;
#endif

struct Interface { std::wstring label; std::string id; NET_LUID luid; bool active; };
struct Session {
    std::vector<Interface> interfaces;
    std::string selected;
#if defined(APP_EtherBoy)
    ether::Monitor monitor;
#endif
};
#if defined(APP_EtherBoy)
auto preferredAdapter(const std::vector<Interface>& interfaces){
    DWORD index{};
    NET_LUID routed{};
    // Consult the local routing table. GetBestInterface sends no traffic.
    if(GetBestInterface(htonl(0x01010101),&index)==NO_ERROR)ConvertInterfaceIndexToLuid(index,&routed);
    auto first=interfaces.end();
    for(auto i=interfaces.begin();i!=interfaces.end();++i){
        if(!i->active)continue;
        MIB_IF_ROW2 row{};row.InterfaceLuid=i->luid;
        if(GetIfEntry2(&row)!=NO_ERROR || row.PhysicalAddressLength!=6)continue;
        if(i->luid.Value==routed.Value)return i;
        if(first==interfaces.end())first=i;
    }
    return first;
}
#endif

ULONG enumerate(std::vector<Interface>& interfaces) {
    ULONG size = 15000;
    std::vector<BYTE> buffer(size);
    ULONG result;
    do {
        buffer.resize(size);
        auto first = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
        result = GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, first, &size);
        if (result == NO_ERROR) {
            interfaces.clear();
            for (auto row = first; row; row = row->Next)
                interfaces.push_back({row->FriendlyName, row->AdapterName, row->Luid,
                    row->OperStatus == IfOperStatusUp && row->IfType != IF_TYPE_SOFTWARE_LOOPBACK});
        }
    } while (result == ERROR_BUFFER_OVERFLOW);
    return result;
}

INT_PTR CALLBACK adapterDialog(HWND dlg, UINT msg, WPARAM wp, LPARAM lp) {
    HWND list = GetDlgItem(dlg, 1000);
    if (msg == WM_INITDIALOG) {
        auto state = reinterpret_cast<Session*>(lp);
        SetWindowLongPtr(dlg, DWLP_USER, lp);
        auto result = enumerate(state->interfaces);
        if (result != NO_ERROR) {
            MessageBox(dlg, result == ERROR_NO_DATA ? L"No adapters available." : L"Windows could not enumerate the adapters.", title, MB_OK);
            EndDialog(dlg, IDCANCEL);
            return TRUE;
        }
        LVCOLUMN col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        wchar_t label[] = L"Network Adapter";
        col.pszText = label;
        RECT rect{};
        GetClientRect(list, &rect);
        col.cx = rect.right - GetSystemMetrics(SM_CXVSCROLL);
        ListView_InsertColumn(list, 0, &col);
        for (int i = 0; i < static_cast<int>(state->interfaces.size()); ++i) {
            auto& nic = state->interfaces[i];
            LVITEM item{};
            item.mask = LVIF_TEXT | LVIF_PARAM;
            item.iItem = i;
            item.pszText = nic.label.data();
            item.lParam = i;
            int index = ListView_InsertItem(list, &item);
            if (index >= 0 && (nic.id == state->selected || (state->selected.empty() && i == 0)))
                ListView_SetItemState(list, index, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }
        return TRUE;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == IDOK) {
        LVITEM item{};
        item.mask = LVIF_PARAM;
        item.iItem = ListView_GetNextItem(list, -1, LVNI_SELECTED);
        if (item.iItem < 0 || !ListView_GetItem(list, &item)) return TRUE;
        auto state = reinterpret_cast<Session*>(GetWindowLongPtr(dlg, DWLP_USER));
        const auto& nic = state->interfaces.at(item.lParam);
        state->selected = nic.id;
#if defined(APP_EtherBoy)
        state->monitor.select(nic.luid,nic.id,nic.label);
#endif
        EndDialog(dlg, IDOK);
        return TRUE;
    }
    if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL)) {
        EndDialog(dlg, IDCANCEL);
        return TRUE;
    }
    return FALSE;
}

void configureMenu(HMENU menu) {
    for (int i = 0; i < GetMenuItemCount(menu); ++i) {
        if (auto child = GetSubMenu(menu, i)) configureMenu(child);
        else {
            auto id = GetMenuItemID(menu, i);
#if defined(APP_EtherBoy)
            if(id>=1800 && id<1806)continue;
            if (ether::nameCommand(id) || id==125 || id==129 || id==10023 || id==120 || id==175 || id==177 ||
                id==11199 || id==176 || id==172)continue;
            if (id==111 || id==112 || id==121 || id==122 || id==170 || id==171 || id==173 || id==174) continue;
#endif
            if (id != adapter && id != quit) EnableMenuItem(menu, i, MF_BYPOSITION | MF_GRAYED);
        }
    }
}

LRESULT CALLBACK frame(HWND window, UINT msg, WPARAM wp, LPARAM lp) {
#if defined(APP_EtherBoy)
    auto state=reinterpret_cast<Session*>(GetWindowLongPtr(window,GWLP_USERDATA));
    if (state) {
        auto& m=state->monitor;
        if(msg==WM_CAPTURECHANGED)m.dragButton=0;
        if((msg==WM_LBUTTONDOWN || msg==WM_RBUTTONDOWN || msg==WM_LBUTTONUP ||
            msg==WM_RBUTTONUP || msg==WM_LBUTTONDBLCLK) && ether::zoomMouse(window,m,msg,lp))return 0;
        if(msg==WM_TIMER && wp==1){
            auto previous=m.previousTime;m.tick(GetTickCount64());
            if(m.previousTime!=previous)ether::refreshSummaries(m);
            InvalidateRect(window,nullptr,FALSE);return 0;
        }
        if(msg==WM_SIZE){ether::position(m,LOWORD(lp),HIWORD(lp));return 0;}
        if(msg==WM_PAINT){ether::paint(window,m);return 0;}
        if(msg==WM_ERASEBKGND) return 1;
        if(msg==WM_HSCROLL){
            for(size_t i=0;i<m.sliders.size();++i) if(m.sliders[i]==reinterpret_cast<HWND>(lp))
                m.values[i]=static_cast<int>(SendMessage(m.sliders[i],TBM_GETPOS,0,0));
            InvalidateRect(window,nullptr,FALSE);return 0;
        }
        if(msg==WM_COMMAND){
            UINT id=LOWORD(wp);
            if(id>=1800 && id<1806){
                auto& visible=m.visibleProtocols[id-1800];
                visible=!visible;
                CheckMenuItem(GetMenu(window),id,MF_BYCOMMAND|(visible?MF_CHECKED:MF_UNCHECKED));
                InvalidateRect(window,nullptr,FALSE);
                return 0;
            }
            if(id==11199){
                DialogBoxParam(GetModuleHandle(nullptr),MAKEINTRESOURCE(1400),window,ether::alarmEditor,reinterpret_cast<LPARAM>(&m));
                return 0;
            }
            if(id==176 || id==172){ether::report(window,id==176?L"Alarm History":L"Alarm Counts",ether::alarmReport(m,id==172));return 0;}
            if(id==175 || id==177){
                ether::report(window,id==175?L"Host Report":L"Statistics Report",
                    id==175?ether::hostReport(m):ether::statsReport(m));
                return 0;
            }
            if(id==120){
                m.names.showManufacturer=!m.names.showManufacturer;
                CheckMenuItem(GetMenu(window),120,MF_BYCOMMAND|(m.names.showManufacturer?MF_CHECKED:MF_UNCHECKED));
                ether::refreshSummaries(m);InvalidateRect(window,nullptr,FALSE);return 0;
            }
            if(id==10023){ether::preferences(window,m.names);return 0;}
            if(id==125 || id==129){ether::directory(window,m,id==129);return 0;}
            if(ether::nameCommand(id)){
                m.names.mode=id;
                for(UINT option:{ether::macMode,ether::ipMode,ether::dnsMode,ether::localMode,ether::bestMode})
                    CheckMenuItem(GetMenu(window),option,MF_BYCOMMAND|(option==id?MF_CHECKED:MF_UNCHECKED));
                ether::refreshSummaries(m);InvalidateRect(window,nullptr,FALSE);return 0;
            }
            if(id==170 || id==171 || id==173 || id==174){ether::showSummary(window,m,id);return 0;}
            if(id==111 || id==112 || id==121 || id==122){
                if(id==111 || id==112)m.bytes=id==112; else m.cumulative=id==122;
                CheckMenuRadioItem(GetMenu(window),111,112,m.bytes?112:111,MF_BYCOMMAND);
                CheckMenuRadioItem(GetMenu(window),121,122,m.cumulative?122:121,MF_BYCOMMAND);
                ether::refreshSummaries(m);
                InvalidateRect(window,nullptr,FALSE);return 0;
            }
        }
    }
    if(msg==WM_GETMINMAXINFO){auto info=reinterpret_cast<MINMAXINFO*>(lp);info->ptMinTrackSize={740,480};return 0;}
#endif
    if (msg == WM_CREATE) {
        auto args = reinterpret_cast<CREATESTRUCT*>(lp);
        SetWindowLongPtr(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(args->lpCreateParams));
        configureMenu(GetMenu(window));
#if defined(APP_EtherBoy)
        auto& session=*static_cast<Session*>(args->lpCreateParams);
        auto& m=session.monitor;
        CheckMenuItem(GetMenu(window),ether::bestMode,MF_BYCOMMAND|MF_CHECKED);
        constexpr int upper[]={20,20,32,16,120,120,20};
        for(int i=0;i<7;++i){
            m.sliders[i]=CreateWindow(TRACKBAR_CLASS,ether::sliderNames[i],WS_VISIBLE|WS_CHILD|TBS_NOTICKS,
                0,0,1,1,window,nullptr,args->hInstance,nullptr);
            if(!m.sliders[i]) return -1;
            SendMessage(m.sliders[i],TBM_SETRANGE,TRUE,MAKELONG(1,upper[i]));
            SendMessage(m.sliders[i],TBM_SETPOS,TRUE,m.values[i]);
        }
        CheckMenuRadioItem(GetMenu(window),111,112,112,MF_BYCOMMAND);
        CheckMenuRadioItem(GetMenu(window),121,122,121,MF_BYCOMMAND);
        if(enumerate(session.interfaces)==NO_ERROR){
            auto nic=preferredAdapter(session.interfaces);
            if(nic!=session.interfaces.end()){session.selected=nic->id;m.select(nic->luid,nic->id,nic->label);}
        }
        if(!SetTimer(window,1,150,nullptr))return -1;
#endif
    } else if (msg == WM_COMMAND) {
        if (LOWORD(wp) == adapter)
            DialogBoxParam(GetModuleHandle(nullptr), MAKEINTRESOURCE(8253), window, adapterDialog,
                GetWindowLongPtr(window, GWLP_USERDATA));
        else if (LOWORD(wp) == quit) DestroyWindow(window);
        return 0;
    } else if (msg == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProc(window, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR args, int show) {
#if defined(APP_EtherBoy)
    WSADATA data{};
    if(WSAStartup(MAKEWORD(2,2),&data)!=0)return 18;
    struct WinsockLifetime { ~WinsockLifetime(){WSACleanup();} } winsock;
#endif
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES};
    if (!InitCommonControlsEx(&controls)) return 1;
    WNDCLASS wc{};
#if defined(APP_EtherBoy)
    wc.style=CS_DBLCLKS;
#endif
    wc.lpfnWndProc = frame;
    wc.hInstance = instance;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = GetSysColorBrush(COLOR_APPWORKSPACE);
    wc.lpszClassName = title;
    wc.lpszMenuName = menuName;
    if (!RegisterClass(&wc)) return 2;
    Session state;
    auto window = CreateWindow(title, title, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT,
        CW_USEDEFAULT, CW_USEDEFAULT, nullptr, nullptr, instance, &state);
    auto accelerators = LoadAccelerators(instance, keys);
    if (!window || !GetMenu(window) || !accelerators) return 3;
#if defined(APP_EtherBoy)
    if(wcscmp(args,L"--live-test")==0){
        auto& m=state.monitor;
        const auto until=GetTickCount64()+20000;
        while(GetTickCount64()<until){
            m.tick(GetTickCount64());
            for(const auto& h:m.total.hosts){
                if(m.names.ip(h.first).empty() || !m.rates || ether::watchRows(m.dynamic,h.first).empty())continue;
                HWND watch=ether::showWatch(window,m,h.first,false);
                if(!watch || ListView_GetItemCount(GetDlgItem(watch,1))==0)return 42;
                DestroyWindow(watch);
                return 0;
            }
            Sleep(100);
        }
        return m.total.links.empty()?30:31;
    }
#endif
    if (wcscmp(args, L"--self-test") == 0) {
        if (GetMenuState(GetMenu(window), adapter, MF_BYCOMMAND) == UINT(-1) ||
            GetMenuState(GetMenu(window), quit, MF_BYCOMMAND) == UINT(-1)) return 4;
        HWND dialog = CreateDialogParam(instance, MAKEINTRESOURCE(8253), window, adapterDialog,
            reinterpret_cast<LPARAM>(&state));
        if (!dialog || state.interfaces.empty() ||
            ListView_GetItemCount(GetDlgItem(dialog, 1000)) != static_cast<int>(state.interfaces.size())) return 5;
        SendMessage(dialog, WM_COMMAND, IDOK, 0);
        DestroyWindow(dialog);
#if defined(APP_EtherBoy)
        auto& m=state.monitor;
        // Validate the same Ethernet input path used by live capture, including VLAN tags.
        unsigned char packet[18]{1,2,3,4,5,6,7,8,9,10,11,12,0x81,0,0,1,8,0};
        ether::Graph fixture;
        fixture.frame(packet,15,100,10);
        if(!fixture.links.empty())return 7;
        fixture.frame(packet,sizeof(packet),100,20);
        fixture.frame(packet,sizeof(packet),200,30);
        if(fixture.hosts.size()!=2 || fixture.links.size()!=1 ||
            fixture.links.begin()->second.protocol[0].bytes!=300 || fixture.links.begin()->second.protocol[0].packets!=2)return 8;
        for(UINT id:{170u,171u,173u,174u}){
            auto rows=ether::summaryRows(fixture,id,true,m.names);
            if(rows.size()!=1 || rows[0].traffic.bytes!=300 || rows[0].traffic.packets!=2)return 13;
        }
        m.total=fixture;
        auto report=ether::report(window,L"Host Report",ether::hostReport(m),false);
        if(!report || !GetMenu(report) || GetWindowTextLength(GetDlgItem(report,1))==0)return 25;
        DestroyWindow(report);
        SendMessage(window,WM_COMMAND,122,0);
        for(UINT id:{170u,171u,173u,174u}){
            HWND summary=ether::showSummary(window,m,id,false);
            if(!summary)return 15;
            wchar_t value[32]{};
            ListView_GetItemText(GetDlgItem(summary,1),0,1,value,32);
            if(wcscmp(value,L"300")!=0)return 16;
            DestroyWindow(summary);
        }
        const ether::Mac sender{7,8,9,10,11,12},receiver{1,2,3,4,5,6},third{8,7,6,5,4,3};
        auto rankings=ether::showSummary(window,m,170,false);
        if(!rankings)return 33;
        auto rankingList=GetDlgItem(rankings,1);
        ListView_SetItemState(rankingList,0,LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);
        // A new sender overtakes the selected host in the ranking.
        std::copy(third.begin(),third.end(),packet+6);
        m.total.frame(packet,sizeof(packet),400,35);
        ether::refreshSummaries(m);
        if(ListView_GetNextItem(rankingList,-1,LVNI_SELECTED)!=1)return 34;
        SendMessage(rankings,WM_COMMAND,ether::watchSelectionCommand,0);
        if(!m.watches.count(sender))return 35;
        auto senderWatch=m.watches.at(sender);
        ListView_SetItemState(GetDlgItem(senderWatch,1),0,LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);
        SendMessage(senderWatch,WM_COMMAND,ether::watchSelectionCommand,0);
        if(m.watches.size()!=2 || !m.watches.count(receiver))return 36;
        auto receiverWatch=m.watches.at(receiver);
        // Add return traffic and refresh the two open windows.
        std::copy(sender.begin(),sender.end(),packet);
        std::copy(receiver.begin(),receiver.end(),packet+6);
        m.total.frame(packet,sizeof(packet),64,40);
        SendMessage(senderWatch,WM_TIMER,1,0);
        SendMessage(receiverWatch,WM_TIMER,1,0);
        auto columnEquals=[](HWND watch,int row,int index,const wchar_t* expected){
            wchar_t text[32]{};
            ListView_GetItemText(GetDlgItem(watch,1),row,index,text,32);
            return wcscmp(text,expected)==0;
        };
        if(!columnEquals(senderWatch,0,3,L"300") || !columnEquals(senderWatch,0,5,L"64") ||
           !columnEquals(receiverWatch,0,3,L"64") || !columnEquals(receiverWatch,0,5,L"300"))return 37;
        ListView_SetItemState(GetDlgItem(receiverWatch,1),0,LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);
        SendMessage(receiverWatch,WM_COMMAND,ether::watchSelectionCommand,0);
        if(m.watches.size()!=2 || m.watches.at(sender)!=senderWatch)return 38;
        m.cumulative=false;
        SendMessage(receiverWatch,WM_TIMER,1,0);
        if(ListView_GetItemCount(GetDlgItem(receiverWatch,1))!=0)return 39;
        m.cumulative=true;
        DestroyWindow(rankings);
        DestroyWindow(senderWatch);
        if(m.watches.size()!=1 || !IsWindow(receiverWatch))return 40;
        DestroyWindow(receiverWatch);
        if(!m.watches.empty())return 41;
        fixture.expire(100,100,60);
        if(!fixture.links.empty() || fixture.hosts.size()!=2)return 9;
        fixture.expire(200,100,60);
        if(!fixture.hosts.empty())return 10;
        SendMessage(window,WM_COMMAND,111,0);SendMessage(window,WM_COMMAND,122,0);
        if(m.bytes || !m.cumulative || !m.luid.Value || !m.sliders[6])return 11;
        auto active=preferredAdapter(state.interfaces);
        if(active==state.interfaces.end())return 17;
        m.select(active->luid,active->id,active->label);
        Sleep(1000);m.sample(GetTickCount64());
        if(!m.rates || m.history.size()<2)return 12;
        m.alarms[0].threshold=10;m.byteRate=10240;
        m.checkAlarms();m.checkAlarms();
        if(m.alarms[0].count!=1 || m.alarmEvents.size()!=1)return 26;
        m.byteRate=0;m.checkAlarms();m.byteRate=12000;m.checkAlarms();
        if(m.alarms[0].count!=2 || m.alarmEvents.size()!=2)return 27;
        ether::NodeNames testNames;
        ether::Mac mac{2,3,4,5,6,7};
        SOCKADDR_INET testIP{};testIP.Ipv4.sin_family=AF_INET;InetPtonW(AF_INET,L"192.0.2.1",&testIP.Ipv4.sin_addr);
        testNames.add(mac,testIP);
        if(testNames.label(mac)!=L"192.0.2.1")return 19;
        testNames.dns[L"192.0.2.1"]={L"printer.example.test",ULLONG_MAX};
        if(testNames.label(mac)!=L"printer")return 20;
        testNames.aliases[mac]=L"Office printer";
        if(testNames.label(mac)!=L"Office printer")return 21;
        ether::AliasDialog rename{testNames,mac};
        HWND nameEditor=CreateDialogParam(instance,MAKEINTRESOURCE(17200),window,ether::aliasDialog,
            reinterpret_cast<LPARAM>(&rename));
        wchar_t editValue[128]{};
        if(!nameEditor || !GetDlgItemText(nameEditor,17205,editValue,128) || wcscmp(editValue,L"Office printer"))return 28;
        DestroyWindow(nameEditor);
        for(UINT command:{120u,1800u}){
            SendMessage(window,WM_COMMAND,command,0);
        }
        if(!m.names.showManufacturer || m.visibleProtocols[0] ||
            !(GetMenuState(GetMenu(window),120,MF_BYCOMMAND)&MF_CHECKED))return 29;
        std::istringstream vendorFixture("02:01:02:00:00:00\tTest Vendor\n");
        testNames.loadVendors(vendorFixture);
        testNames.showManufacturer=true;
        if(testNames.label({2,1,2,3,4,5})!=L"02:01:02:03:04:05 (Test Vendor)")return 32;
        for(UINT mode:{ether::ipMode,ether::dnsMode,ether::localMode,ether::macMode,ether::bestMode}){
            SendMessage(window,WM_COMMAND,mode,0);
            if(m.names.mode!=mode || !(GetMenuState(GetMenu(window),mode,MF_BYCOMMAND)&MF_CHECKED))return 22;
        }
        if(m.names.nodes.empty())return 23;
        auto hostList=ether::directory(window,m,false,false);
        if(!hostList || ListView_GetItemCount(GetDlgItem(hostList,1))==0)return 24;
        ListView_SetItemState(GetDlgItem(hostList,1),0,LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);
        SendMessage(hostList,WM_COMMAND,3,0);
        if(m.watches.size()!=1)return 43;
        DestroyWindow(m.watches.begin()->second);
        DestroyWindow(hostList);
#endif
        return state.selected.empty() ? 6 : 0;
    }
    ShowWindow(window, show);
    MSG msg{};
    while (GetMessage(&msg, nullptr, 0, 0) > 0) {
        if ((msg.hwnd!=window && !IsChild(window,msg.hwnd)) || !TranslateAccelerator(window, accelerators, &msg)) {
            TranslateMessage(&msg);
            DispatchMessage(&msg);
        }
    }
    return static_cast<int>(msg.wParam);
}
