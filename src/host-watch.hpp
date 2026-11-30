#pragma once

namespace ether {

struct WatchRow {
    Mac peer;
    size_t protocol;
    Volume sent;
    Volume received;
};

inline std::vector<WatchRow> watchRows(const Graph& graph,const Mac& host) {
    std::vector<WatchRow> rows;
    for(const auto& [endpoints,edge]:graph.links){
        const bool fromFirst=endpoints.first==host;
        if(!fromFirst && endpoints.second!=host)continue;
        const auto& peer=fromFirst?endpoints.second:endpoints.first;
        for(size_t index=0;index<edge.protocol.size();++index){
            if(!edge.protocol[index].packets)continue;
            const auto [sent,received]=edge.trafficFrom(index,fromFirst,host==peer);
            rows.push_back({peer,index,sent,received});
        }
    }
    std::sort(rows.begin(),rows.end(),[](const WatchRow& a,const WatchRow& b){
        return std::tie(a.peer,a.protocol)<std::tie(b.peer,b.protocol);
    });
    return rows;
}

struct WatchView {
    Monitor& monitor;
    Mac host;
    std::vector<WatchRow> rows;
};

inline const WatchRow* selectedPeer(HWND list,const WatchView& view) {
    const int selected=ListView_GetNextItem(list,-1,LVNI_SELECTED);
    return selected>=0 && static_cast<size_t>(selected)<view.rows.size()?&view.rows[selected]:nullptr;
}

inline void refreshWatch(HWND window,WatchView& view) {
    constexpr int statusControl=3;
    auto& monitor=view.monitor;
    auto list=GetDlgItem(window,1);
    std::optional<std::pair<Mac,size_t>> selection;
    if(const auto row=selectedPeer(list,view))selection={{row->peer,row->protocol}};
    view.rows=watchRows(monitor.cumulative?monitor.total:monitor.dynamic,view.host);
    const auto mac=macName(view.host);
    const auto label=monitor.names.label(view.host);
    SetWindowText(window,(L"Live Watch — "+label+(label==mac?L"":L" ("+mac+L")")).c_str());
    std::wstring status=(monitor.cumulative?L"Cumulative":L"Dynamic")+std::wstring(L"  |  ")+monitor.adapterName;
    if(view.rows.empty())status+=L"  |  No captured peer traffic in this view.";
    SetDlgItemText(window,statusControl,status.c_str());

    SendMessage(list,WM_SETREDRAW,FALSE,0);
    int oldCount=ListView_GetItemCount(list);
    for(int i=0;i<static_cast<int>(view.rows.size());++i){
        const auto& row=view.rows[i];
        auto peerLabel=monitor.names.label(row.peer);
        const auto peerMac=macName(row.peer);
        if(peerLabel!=peerMac)peerLabel+=L" ("+peerMac+L")";
        std::wstring cells[]={std::move(peerLabel),monitor.names.ip(row.peer,true),protocols[row.protocol],
            std::to_wstring(row.sent.bytes),std::to_wstring(row.sent.packets),
            std::to_wstring(row.received.bytes),std::to_wstring(row.received.packets)};
        if(i>=oldCount){
            LVITEM item{};
            item.mask=LVIF_TEXT;
            item.iItem=i;
            item.pszText=cells[0].data();
            if(ListView_InsertItem(list,&item)<0)break;
        }else ListView_SetItemText(list,i,0,cells[0].data());
        for(int column=1;column<7;++column)ListView_SetItemText(list,i,column,cells[column].data());
        const bool select=selection && *selection==std::make_pair(row.peer,row.protocol);
        ListView_SetItemState(list,i,select?LVIS_SELECTED|LVIS_FOCUSED:0,LVIS_SELECTED|LVIS_FOCUSED);
    }
    while(oldCount>static_cast<int>(view.rows.size()))ListView_DeleteItem(list,--oldCount);
    SendMessage(list,WM_SETREDRAW,TRUE,0);
    InvalidateRect(list,nullptr,FALSE);
    const auto selected=selectedPeer(list,view);
    EnableWindow(GetDlgItem(window,watchSelectionCommand),selected && selected->peer!=view.host);
}

inline LRESULT CALLBACK watchFrame(HWND window,UINT message,WPARAM wp,LPARAM lp) {
    auto view=reinterpret_cast<WatchView*>(GetWindowLongPtr(window,GWLP_USERDATA));
    if(message==WM_CREATE){
        const auto create=reinterpret_cast<CREATESTRUCT*>(lp);
        const auto& requested=*static_cast<WatchView*>(create->lpCreateParams);
        view=new WatchView{requested.monitor,requested.host,{}};
        SetWindowLongPtr(window,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(view));
        auto list=CreateWindowEx(WS_EX_CLIENTEDGE,WC_LISTVIEW,L"",WS_VISIBLE|WS_CHILD|LVS_REPORT|LVS_SINGLESEL,
            0,0,0,0,window,reinterpret_cast<HMENU>(1),create->hInstance,nullptr);
        auto button=CreateWindow(L"BUTTON",L"Watch Peer...",WS_VISIBLE|WS_CHILD|WS_DISABLED,
            0,0,0,0,window,reinterpret_cast<HMENU>(static_cast<INT_PTR>(watchSelectionCommand)),create->hInstance,nullptr);
        auto status=CreateWindow(L"STATIC",L"",WS_VISIBLE|WS_CHILD|SS_ENDELLIPSIS,
            0,0,0,0,window,reinterpret_cast<HMENU>(3),create->hInstance,nullptr);
        auto snapshot=CreateWindow(L"BUTTON",L"Activity Report...",WS_VISIBLE|WS_CHILD,
            0,0,0,0,window,reinterpret_cast<HMENU>(4),create->hInstance,nullptr);
        if(!list || !button || !status || !snapshot || !SetTimer(window,1,1000,nullptr))return -1;
        auto font=reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT));
        SendMessage(button,WM_SETFONT,font,FALSE);
        SendMessage(status,WM_SETFONT,font,FALSE);
        SendMessage(snapshot,WM_SETFONT,font,FALSE);
        ListView_SetExtendedListViewStyle(list,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|LVS_EX_LABELTIP);
        wchar_t headings[][18]={L"Peer",L"IP Addresses",L"Protocol",L"Bytes Sent",L"Packets Sent",L"Bytes Received",L"Packets Received"};
        const int widths[]={221,185,78,90,90,106,108};
        for(int i=0;i<7;++i){
            LVCOLUMN column{};
            column.mask=LVCF_TEXT|LVCF_WIDTH|LVCF_FMT;
            column.pszText=headings[i];
            column.cx=widths[i];
            column.fmt=i<3?LVCFMT_LEFT:LVCFMT_RIGHT;
            ListView_InsertColumn(list,i,&column);
        }
        refreshWatch(window,*view);
        return 0;
    }
    if(view){
        auto list=GetDlgItem(window,1);
        if(message==WM_TIMER && wp==1){refreshWatch(window,*view);return 0;}
        if(message==WM_SIZE){
            int width=LOWORD(lp),height=HIWORD(lp);
            MoveWindow(GetDlgItem(window,3),8,6,(std::max)(0,width-16),18,TRUE);
            MoveWindow(list,0,28,width,(std::max)(0,height-64),TRUE);
            MoveWindow(GetDlgItem(window,watchSelectionCommand),6,height-31,125,25,TRUE);
            MoveWindow(GetDlgItem(window,4),137,height-31,125,25,TRUE);
            return 0;
        }
        if(message==WM_NOTIFY && wp==1){
            const auto info=reinterpret_cast<NMHDR*>(lp);
            if(info->code==LVN_ITEMCHANGED){
                const auto row=selectedPeer(list,*view);
                EnableWindow(GetDlgItem(window,watchSelectionCommand),row && row->peer!=view->host);
            }
            if((info->code==NM_DBLCLK && reinterpret_cast<NMITEMACTIVATE*>(lp)->iItem>=0) ||
                (info->code==LVN_KEYDOWN && reinterpret_cast<NMLVKEYDOWN*>(lp)->wVKey==VK_RETURN))
                SendMessage(window,WM_COMMAND,watchSelectionCommand,0);
        }
        if(message==WM_COMMAND && LOWORD(wp)==watchSelectionCommand){
            if(const auto row=selectedPeer(list,*view);row && row->peer!=view->host)
                showWatch(GetWindow(window,GW_OWNER),view->monitor,row->peer,IsWindowVisible(window)!=FALSE);
            return 0;
        }
        if(message==WM_COMMAND && LOWORD(wp)==4){
            report(window,L"Host Activity",hostReport(view->monitor,&view->host));
            return 0;
        }
        if(message==WM_NCDESTROY){
            KillTimer(window,1);
            auto& watches=view->monitor.watches;
            auto existing=watches.find(view->host);
            if(existing!=watches.end() && existing->second==window)watches.erase(existing);
            SetWindowLongPtr(window,GWLP_USERDATA,0);
            delete view;
        }
    }
    return DefWindowProc(window,message,wp,lp);
}

inline HWND showWatch(HWND owner,Monitor& monitor,const Mac& host,bool visible) {
    auto existing=monitor.watches.find(host);
    HWND window=existing==monitor.watches.end()?nullptr:existing->second;
    if(!window){
        WNDCLASS wc{};
        wc.lpfnWndProc=watchFrame;
        wc.hInstance=GetModuleHandle(nullptr);
        wc.lpszClassName=L"EtherBoyHostWatch";
        wc.hCursor=LoadCursor(nullptr,IDC_ARROW);
        wc.hbrBackground=GetSysColorBrush(COLOR_BTNFACE);
        RegisterClass(&wc);
        WatchView context{monitor,host,{}};
        window=CreateWindow(wc.lpszClassName,L"Live Watch",WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,
            CW_USEDEFAULT,CW_USEDEFAULT,924,355,owner,nullptr,wc.hInstance,&context);
        if(!window)return nullptr;
        monitor.watches.emplace(host,window);
    }
    if(visible){
        ShowWindow(window,IsIconic(window)?SW_RESTORE:SW_SHOW);
        SetForegroundWindow(window);
        SetFocus(GetDlgItem(window,1));
    }
    return window;
}

}
