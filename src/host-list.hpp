#pragma once
namespace ether {
inline INT_PTR CALLBACK alarmEditor(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    if(msg==WM_INITDIALOG){
        auto m=reinterpret_cast<Monitor*>(lp);SetWindowLongPtr(w,DWLP_USER,lp);
        for(int i=0;i<3;++i)if(m->alarms[i].threshold>0)
            SetDlgItemText(w,1400+i,number(m->alarms[i].threshold,2).c_str());
        return TRUE;
    }
    if(msg==WM_COMMAND && LOWORD(wp)==IDOK){
        auto m=reinterpret_cast<Monitor*>(GetWindowLongPtr(w,DWLP_USER));
        std::array<double,3> thresholds{};
        for(int i=0;i<3;++i){
            wchar_t value[40]{},*end=nullptr;
            GetDlgItemText(w,1400+i,value,40);if(!*value)continue;
            thresholds[i]=wcstod(value,&end);
            if(end==value || *end || !std::isfinite(thresholds[i]) || thresholds[i]<=0 || (i==2 && thresholds[i]>100)){
                MessageBox(w,L"Enter a positive threshold, or leave it blank to disable the alarm. Load runs from 0 to 100 percent.",
                    L"Traffic thresholds",MB_ICONERROR);return TRUE;
            }
        }
        for(int i=0;i<3;++i)if(m->alarms[i].threshold!=thresholds[i]){
            m->alarms[i].threshold=thresholds[i];m->alarms[i].above=false;
        }
        EndDialog(w,IDOK);return TRUE;
    }
    if(msg==WM_CLOSE || (msg==WM_COMMAND && LOWORD(wp)==IDCANCEL)){EndDialog(w,IDCANCEL);return TRUE;}
    return FALSE;
}
inline INT_PTR CALLBACK resolutionPage(HWND w,UINT msg,WPARAM,LPARAM lp){
    constexpr int checkbox=0x2db4;
    if(msg==WM_INITDIALOG){
        auto page=reinterpret_cast<PROPSHEETPAGE*>(lp);
        SetWindowLongPtr(w,GWLP_USERDATA,page->lParam);
        auto names=reinterpret_cast<NodeNames*>(page->lParam);
        CheckDlgButton(w,checkbox,names->resolveEnabled?BST_CHECKED:BST_UNCHECKED);
        return TRUE;
    }
    if(msg==WM_NOTIFY && reinterpret_cast<NMHDR*>(lp)->code==PSN_APPLY){
        auto names=reinterpret_cast<NodeNames*>(GetWindowLongPtr(w,GWLP_USERDATA));
        DWORD enabled=IsDlgButtonChecked(w,checkbox)==BST_CHECKED;
        auto result=RegSetKeyValue(HKEY_CURRENT_USER,NodeNames::settingsKey,L"Resolve IP names",REG_DWORD,&enabled,sizeof(enabled));
        if(result!=ERROR_SUCCESS)MessageBox(w,L"Could not save this preference.",L"EtherBoy",MB_ICONERROR);
        else names->resolveEnabled=enabled!=0;
        SetWindowLongPtr(w,DWLP_MSGRESULT,result==ERROR_SUCCESS?PSNRET_NOERROR:PSNRET_INVALID);
        return TRUE;
    }
    return FALSE;
}
inline void preferences(HWND parent,NodeNames& names){
    PROPSHEETPAGE page{};page.dwSize=sizeof(page);page.hInstance=GetModuleHandle(nullptr);
    page.pszTemplate=MAKEINTRESOURCE(12005);page.pfnDlgProc=resolutionPage;page.lParam=reinterpret_cast<LPARAM>(&names);
    PROPSHEETHEADER sheet{};sheet.dwSize=sizeof(sheet);sheet.dwFlags=PSH_PROPSHEETPAGE|PSH_NOAPPLYNOW;
    sheet.hwndParent=parent;sheet.hInstance=page.hInstance;sheet.pszCaption=L"Preferences";sheet.nPages=1;sheet.ppsp=&page;
    PropertySheet(&sheet);
}
struct DirectoryView {
    Monitor* monitor{};
    bool editor{};
    int sort{};
    bool descending{};
    std::vector<Mac> rows;
};
inline std::wstring cell(const NodeNames& n,const Mac& mac,int col){
    switch(col){
    case 0:return macName(mac);
    case 1:return n.localName(mac);
    case 2:return n.ip(mac,true);
    default:return n.dnsName(mac);
    }
}
inline void updateDirectory(HWND w){
    auto v=reinterpret_cast<DirectoryView*>(GetWindowLongPtr(w,GWLP_USERDATA));
    if(!v)return;
    HWND list=GetDlgItem(w,1);
    int selected=ListView_GetNextItem(list,-1,LVNI_SELECTED);
    bool keep=selected>=0 && static_cast<size_t>(selected)<v->rows.size();
    Mac selection=keep?v->rows[selected]:Mac{};
    auto& m=*v->monitor;
    std::set<Mac> all;
    for(auto& n:m.names.nodes)all.insert(n.first);
    for(auto& n:m.total.hosts)all.insert(n.first);
    v->rows.assign(all.begin(),all.end());
    auto volume=[&](const Mac& mac,int col)->Tick{
        auto h=m.total.hosts.find(mac);
        if(h==m.total.hosts.end())return 0;
        return col==4?h->second.sent.bytes:h->second.received.bytes;
    };
    std::sort(v->rows.begin(),v->rows.end(),[&](const Mac& a,const Mac& b){
        int order;
        if(v->sort<4)order=cell(m.names,a,v->sort).compare(cell(m.names,b,v->sort));
        else{auto x=volume(a,v->sort),y=volume(b,v->sort);order=x==y?0:x<y?-1:1;}
        return order?(v->descending?order>0:order<0):a<b;
    });
    SendMessage(list,WM_SETREDRAW,FALSE,0);
    int old=ListView_GetItemCount(list);
    for(int i=0;i<static_cast<int>(v->rows.size());++i){
        const auto& mac=v->rows[i];
        for(int c=0;c<(v->editor?4:6);++c){
            auto s=c<4?cell(m.names,mac,c):std::to_wstring(volume(mac,c));
            if(c==0 && i>=old){LVITEM it{};it.mask=LVIF_TEXT;it.iItem=i;it.pszText=s.data();ListView_InsertItem(list,&it);}
            else ListView_SetItemText(list,i,c,s.data());
        }
        ListView_SetItemState(list,i,keep && mac==selection?LVIS_SELECTED|LVIS_FOCUSED:0,LVIS_SELECTED|LVIS_FOCUSED);
    }
    while(old>static_cast<int>(v->rows.size()))ListView_DeleteItem(list,--old);
    SendMessage(list,WM_SETREDRAW,TRUE,0);InvalidateRect(list,nullptr,FALSE);
}
struct AliasDialog { NodeNames& names;Mac mac; };
inline INT_PTR CALLBACK aliasDialog(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    constexpr int edit=17205;
    if(msg==WM_INITDIALOG){
        auto d=reinterpret_cast<AliasDialog*>(lp);SetWindowLongPtr(w,DWLP_USER,lp);
        SetWindowText(w,(L"Edit Local Name — "+macName(d->mac)).c_str());
        SendDlgItemMessage(w,edit,EM_SETLIMITTEXT,127,0);
        SetDlgItemText(w,edit,d->names.aliases[d->mac].c_str());
        return TRUE;
    }
    if(msg==WM_COMMAND && LOWORD(wp)==IDOK){
        auto d=reinterpret_cast<AliasDialog*>(GetWindowLongPtr(w,DWLP_USER));wchar_t value[128]{};
        GetDlgItemText(w,edit,value,128);
        if(!d->names.saveAlias(d->mac,value)){MessageBox(w,L"Could not save this name for your Windows account.",L"EtherBoy",MB_ICONERROR);return TRUE;}
        EndDialog(w,IDOK);return TRUE;
    }
    if(msg==WM_CLOSE || (msg==WM_COMMAND && LOWORD(wp)==IDCANCEL)){EndDialog(w,IDCANCEL);return TRUE;}
    return FALSE;
}
inline LRESULT CALLBACK directoryFrame(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    auto v=reinterpret_cast<DirectoryView*>(GetWindowLongPtr(w,GWLP_USERDATA));
    if(msg==WM_CREATE){
        auto cs=reinterpret_cast<CREATESTRUCT*>(lp);
        v=static_cast<DirectoryView*>(cs->lpCreateParams);
        SetWindowLongPtr(w,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(v));
        HWND list=CreateWindowEx(WS_EX_CLIENTEDGE,WC_LISTVIEW,L"",WS_VISIBLE|WS_CHILD|LVS_REPORT|LVS_SINGLESEL,
            0,0,0,0,w,reinterpret_cast<HMENU>(1),cs->hInstance,nullptr);
        if(!list)return -1;
        ListView_SetExtendedListViewStyle(list,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER);
        wchar_t headings[][18]={L"MAC Address",L"Local Name",L"IP Addresses",L"IP Name",L"Bytes Sent",L"Bytes Received"};
        const int widths[]={150,145,255,180,105,105};
        for(int i=0;i<(v->editor?4:6);++i){LVCOLUMN c{};c.mask=LVCF_TEXT|LVCF_WIDTH;c.pszText=headings[i];c.cx=widths[i];ListView_InsertColumn(list,i,&c);}
        CreateWindow(L"BUTTON",L"Edit Local Name...",WS_VISIBLE|WS_CHILD,0,0,1,1,w,reinterpret_cast<HMENU>(2),cs->hInstance,nullptr);
        if(!v->editor)CreateWindow(L"BUTTON",L"Watch Host...",WS_VISIBLE|WS_CHILD,0,0,1,1,w,
            reinterpret_cast<HMENU>(3),cs->hInstance,nullptr);
        SetTimer(w,1,1500,nullptr);updateDirectory(w);return 0;
    }
    if(msg==WM_TIMER){updateDirectory(w);return 0;}
    if(msg==WM_SIZE){
        int h=HIWORD(lp);
        MoveWindow(GetDlgItem(w,1),0,0,LOWORD(lp),(std::max)(0,h-36),TRUE);
        MoveWindow(GetDlgItem(w,2),4,h-32,150,28,TRUE);
        if(auto activity=GetDlgItem(w,3))MoveWindow(activity,160,h-32,150,28,TRUE);
        return 0;
    }
    if(msg==WM_NOTIFY){
        auto n=reinterpret_cast<NMHDR*>(lp);
        if(n->code==LVN_COLUMNCLICK){
            int col=reinterpret_cast<NMLISTVIEW*>(lp)->iSubItem;
            v->descending=v->sort==col?!v->descending:false;v->sort=col;updateDirectory(w);return 0;
        }
        if(n->code==NM_DBLCLK)SendMessage(w,WM_COMMAND,v->editor?2:3,0);
    }
    if(msg==WM_COMMAND && (LOWORD(wp)==2 || LOWORD(wp)==3)){
        int i=ListView_GetNextItem(GetDlgItem(w,1),-1,LVNI_SELECTED);
        if(i>=0 && static_cast<size_t>(i)<v->rows.size()){
            if(LOWORD(wp)==3)showWatch(GetWindow(w,GW_OWNER),*v->monitor,v->rows[i],IsWindowVisible(w)!=FALSE);
            else{
                AliasDialog d{v->monitor->names,v->rows[i]};
                DialogBoxParam(GetModuleHandle(nullptr),MAKEINTRESOURCE(17200),w,aliasDialog,reinterpret_cast<LPARAM>(&d));
                updateDirectory(w);InvalidateRect(GetWindow(w,GW_OWNER),nullptr,FALSE);
            }
        }
        return 0;
    }
    if(msg==WM_NCDESTROY){SetWindowLongPtr(w,GWLP_USERDATA,0);delete v;}
    return DefWindowProc(w,msg,wp,lp);
}
inline HWND directory(HWND parent,Monitor& m,bool editor,bool visible=true){
    auto title=editor?L"Name Table Editor":L"Host List";
    HWND w=GetWindow(parent,GW_HWNDFIRST);
    for(;w;w=GetWindow(w,GW_HWNDNEXT)){
        if(GetWindow(w,GW_OWNER)!=parent)continue;
        wchar_t caption[24]{};GetWindowText(w,caption,24);
        if(wcscmp(caption,title)==0)break;
    }
    if(!w){
        WNDCLASS wc{};wc.lpfnWndProc=directoryFrame;wc.hInstance=GetModuleHandle(nullptr);wc.lpszClassName=L"EtherBoyDirectory";
        wc.hCursor=LoadCursor(nullptr,IDC_ARROW);RegisterClass(&wc);
        auto* v=new DirectoryView{};v->monitor=&m;v->editor=editor;
        w=CreateWindow(wc.lpszClassName,title,WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,editor?790:990,360,parent,nullptr,wc.hInstance,v);
    }
    if(w && visible){ShowWindow(w,SW_SHOWNORMAL);SetForegroundWindow(w);}
    return w;
}
}
