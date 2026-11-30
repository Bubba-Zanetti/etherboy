#pragma once
#include <ws2tcpip.h>
#include <future>
#include <set>
#include <fstream>
#include <filesystem>
#pragma comment(lib,"Ws2_32.lib")
#pragma comment(lib,"Advapi32.lib")

namespace ether {
using Mac = std::array<unsigned char,6>;
using Tick = unsigned long long;
inline std::wstring macName(const Mac& a) {
    wchar_t text[24];
    swprintf_s(text,L"%02X:%02X:%02X:%02X:%02X:%02X",a[0],a[1],a[2],a[3],a[4],a[5]);
    return text;
}
constexpr UINT macMode=119, ipMode=7119, dnsMode=7129, localMode=118, bestMode=7130;
inline bool nameCommand(UINT id) {
    return id==macMode || id==ipMode || id==dnsMode || id==localMode || id==bestMode;
}
struct NodeInfo {
    std::map<std::wstring,SOCKADDR_INET> addresses;
    std::wstring computer;
};
struct DnsEntry { std::wstring name; Tick expires{}; };
struct NodeNames {
    UINT mode=bestMode;
    bool resolveEnabled=true;
    bool showManufacturer=false;
    std::map<std::wstring,std::wstring> vendors;
    std::map<Mac,NodeInfo> nodes;
    struct ArpEntry { Mac mac; SOCKADDR_INET address; Tick last; };
    std::map<ULONG,ArpEntry> arp;
    std::map<std::wstring,DnsEntry> dns;
    std::map<Mac,std::wstring> aliases;
    std::wstring pending;
    std::future<std::wstring> query;
    unsigned generation{}, queryGeneration{};
    Tick refreshed{};
    static constexpr auto aliasKey=L"Software\\NetBoy\\EtherBoy\\Node Names";
    static constexpr auto settingsKey=L"Software\\NetBoy\\EtherBoy";
    NodeNames(){
        wchar_t exe[32768]{};
        if(GetModuleFileName(nullptr,exe,32768)){
            std::ifstream file(std::filesystem::path(exe).parent_path()/L"manf");
            loadVendors(file);
        }
        DWORD value=1,size=sizeof(value);
        if(RegGetValue(HKEY_CURRENT_USER,settingsKey,L"Resolve IP names",RRF_RT_REG_DWORD,nullptr,&value,&size)==ERROR_SUCCESS)
            resolveEnabled=value!=0;
    }

    void loadVendors(std::istream& file){
        for(std::string line;std::getline(file,line);){
            if(!line.empty() && line.back()=='\r')line.pop_back();
            if(line.size()<=18 || line.find('\t')!=17)continue;
            vendors.emplace(std::wstring(line.begin(),line.begin()+8),std::wstring(line.begin()+18,line.end()));
        }
    }

    void reset() { nodes.clear(); arp.clear(); dns.clear(); refreshed=0; ++generation; }
    void observe(const unsigned char* p,unsigned len,Tick now) {
        if(len<14)return;
        Mac src;std::copy_n(p+6,6,src.begin());loadAlias(src);
        Mac dst;std::copy_n(p,6,dst.begin());loadAlias(dst);
        unsigned pos=12;
        while((p[pos]==0x81 && p[pos+1]==0) || (p[pos]==0x88 && p[pos+1]==0xa8)){
            pos+=4;if(pos+2>len)return;
        }
        if(p[pos]!=8 || p[pos+1]!=6 || pos+30>len)return;
        const auto a=p+pos+2;
        if(a[0]!=0 || a[1]!=1 || a[2]!=8 || a[3]!=0 || a[4]!=6 || a[5]!=4 ||
            a[6]!=0 || (a[7]!=1 && a[7]!=2) || !std::equal(src.begin(),src.end(),a+8) ||
            !a[14] || a[14]>=224 || (src[0]&1))return;
        SOCKADDR_INET ip{};ip.Ipv4.sin_family=AF_INET;memcpy(&ip.Ipv4.sin_addr,a+14,4);
        auto address=ip.Ipv4.sin_addr.s_addr;
        auto old=arp.find(address);
        if(old!=arp.end() && old->second.mac==src){old->second.last=now;return;}
        arp[address]={src,ip,now};refreshed=0;
    }
    void loadAlias(const Mac& mac) {
        if(aliases.count(mac))return;
        wchar_t value[128]{};
        DWORD bytes=sizeof(value);
        if(RegGetValue(HKEY_CURRENT_USER,aliasKey,macName(mac).c_str(),RRF_RT_REG_SZ,nullptr,value,&bytes)==ERROR_SUCCESS)
            aliases[mac]=value;
        else aliases[mac]={};
    }
    bool saveAlias(const Mac& mac,const std::wstring& text) {
        auto key=macName(mac);
        LSTATUS result=text.empty()?RegDeleteKeyValue(HKEY_CURRENT_USER,aliasKey,key.c_str()):
            RegSetKeyValue(HKEY_CURRENT_USER,aliasKey,key.c_str(),REG_SZ,text.c_str(),static_cast<DWORD>((text.size()+1)*sizeof(wchar_t)));
        if(result!=ERROR_SUCCESS && !(text.empty() && result==ERROR_FILE_NOT_FOUND))return false;
        aliases[mac]=text; return true;
    }
    void add(const Mac& mac,SOCKADDR_INET ip) {
        if((mac[0]&1) || mac==Mac{})return;
        wchar_t text[96]{};
        if(GetNameInfoW(reinterpret_cast<const sockaddr*>(&ip),ip.si_family==AF_INET?sizeof(sockaddr_in):sizeof(sockaddr_in6),
            text,96,nullptr,0,NI_NUMERICHOST)!=0)return;
        nodes[mac].addresses[text]=ip;
        loadAlias(mac);
    }
    void refresh(NET_LUID luid,Tick now) {
        if(!luid.Value || (refreshed && now-refreshed<15000))return;
        refreshed=now;
        PMIB_IPNET_TABLE2 table{};
        if(GetIpNetTable2(AF_UNSPEC,&table)!=NO_ERROR)return;
        nodes.clear();
        for(auto it=arp.begin();it!=arp.end();){
            if(now-it->second.last>300000)it=arp.erase(it);
            else{add(it->second.mac,it->second.address);++it;}
        }
        for(ULONG i=0;i<table->NumEntries;++i){
            auto& r=table->Table[i];
            if(r.InterfaceLuid.Value!=luid.Value || r.PhysicalAddressLength!=6 ||
               r.State==NlnsUnreachable || r.State==NlnsIncomplete)continue;
            Mac m;std::copy_n(r.PhysicalAddress,6,m.begin());
            auto address=r.Address;
            if(address.si_family==AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&address.Ipv6.sin6_addr))address.Ipv6.sin6_scope_id=r.InterfaceIndex;
            add(m,address);
        }
        FreeMibTable(table);
        MIB_IF_ROW2 nic{};nic.InterfaceLuid=luid;
        PMIB_UNICASTIPADDRESS_TABLE local{};
        if(GetIfEntry2(&nic)!=NO_ERROR || nic.PhysicalAddressLength!=6 ||
            GetUnicastIpAddressTable(AF_UNSPEC,&local)!=NO_ERROR)return;
        Mac m;std::copy_n(nic.PhysicalAddress,6,m.begin());
        for(ULONG i=0;i<local->NumEntries;++i){
            auto& row=local->Table[i];
            if(row.InterfaceLuid.Value==luid.Value && row.DadState==IpDadStatePreferred) {
                auto address=row.Address;
                if(address.si_family==AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&address.Ipv6.sin6_addr))address.Ipv6.sin6_scope_id=row.InterfaceIndex;
                add(m,address);
            }
        }
        FreeMibTable(local);
        wchar_t host[256]{};DWORD len=256;
        if(nodes.count(m) && GetComputerNameEx(ComputerNameDnsHostname,host,&len))nodes[m].computer=host;
    }
    void resolve(Tick now) {
        if(query.valid()){
            if(query.wait_for(std::chrono::seconds(0))!=std::future_status::ready)return;
            auto result=query.get();
            if(queryGeneration==generation)dns[pending]={result,now+(result.empty()?300000ull:1800000ull)};
        }
        if(!resolveEnabled)return;
        for(const auto& n:nodes){
            if(!n.second.computer.empty())continue;
            for(const auto& a:n.second.addresses){
                auto cached=dns.find(a.first);
                if(cached!=dns.end() && cached->second.expires>now)continue;
                pending=a.first; queryGeneration=generation;
                query=std::async(std::launch::async,[ip=a.second](){
                    wchar_t name[NI_MAXHOST]{};
                    if(GetNameInfoW(reinterpret_cast<const sockaddr*>(&ip),ip.si_family==AF_INET?sizeof(sockaddr_in):sizeof(sockaddr_in6),
                        name,NI_MAXHOST,nullptr,0,NI_NAMEREQD)!=0)return std::wstring{};
                    return std::wstring(name);
                });
                return;
            }
        }
    }
    std::wstring ip(const Mac& m,bool all=false) const {
        auto i=nodes.find(m);std::wstring value;
        if(i!=nodes.end())for(auto family:{AF_INET,AF_INET6})for(const auto& address:i->second.addresses){
            if(address.second.si_family!=family)continue;
            if(!value.empty())value+=L", ";
            value+=address.first;
            if(!all)return value;
        }
        return value;
    }
    std::wstring dnsName(const Mac& m) const {
        auto i=nodes.find(m);
        if(i==nodes.end())return {};
        if(!i->second.computer.empty())return i->second.computer;
        for(const auto& a:i->second.addresses){
            auto d=dns.find(a.first);
            if(d!=dns.end() && !d->second.name.empty())return d->second.name;
        }
        return {};
    }
    std::wstring localName(const Mac& m) const {
        auto i=aliases.find(m);
        if(i!=aliases.end() && !i->second.empty())return i->second;
        if(m==Mac{255,255,255,255,255,255})return L"Broadcast";
        if(m[0]&1)return L"Multicast";
        return {};
    }
    std::wstring label(const Mac& m) const {
        std::wstring value;
        if(mode==localMode || mode==bestMode)value=localName(m);
        if(value.empty() && (mode==dnsMode || mode==bestMode)){
            value=dnsName(m);
            if(auto dot=value.find(L'.');dot!=std::wstring::npos)value.resize(dot);
        }
        if(value.empty() && (mode==ipMode || mode==bestMode))value=ip(m);
        auto mac=macName(m);
        if(value.empty())value=mac;
        if(showManufacturer){auto vendor=vendors.find(mac.substr(0,8));if(vendor!=vendors.end())value+=L" ("+vendor->second+L")";}
        return value;
    }
};
}
