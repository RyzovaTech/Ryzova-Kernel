/* SPDX-License-Identifier: GPL-3.0-only */
/* The broker and NSTextView share one bounded codec. Indices here count
 * scalars. NSString and NSRange at the public boundary count UTF-16 units. */
enum {
    T35Max=1024,T35Undo=12,T35Depth=16,
    T35Bold=1,T35Italic=2,T35Underline=4,T35Strike=8,T35Heading=16,
    T35Mask=31,T35Shift=21,T35Code=(1<<T35Shift)-1,
    T35Rich=100,T35Best
};
typedef struct T35Text T35Text;
typedef struct T35Output T35Output;
struct T35Text {
    unsigned n,anchor,caret,typing;
    unsigned value[T35Max];
};
struct T35Output { unsigned n; unsigned char bytes[B32Bytes+1]; };
static unsigned u30_encode(unsigned,unsigned char *);

static int
t35_append(T35Text *t,unsigned c,unsigned style)
{
    if(t->n==T35Max || !c || c>0x10ffff || (c>=0xd800 && c<=0xdfff))return 0;
    if(c<32 && c!=9 && c!=10)return 0;
    t->value[t->n++]=c|(style<<T35Shift);
    return 1;
}

static int
t35_plain(T35Text *t,const unsigned char *p,unsigned n,unsigned style)
{
    const unsigned char *end=p+n;
    int ch;
    t->n=0;
    while(p<end){
        ch=compact_utf8_next(&p,end);
        if(ch==13){if(p<end && *p==10)p++;ch=10;}
        if(ch<0 || !t35_append(t,ch,style))return 0;
    }
    return 1;
}

static int
t35_put(T35Output *out,const char *s)
{
    unsigned n=strlen(s);
    if(n>B32Bytes-out->n)return 0;
    memmove(out->bytes+out->n,s,n);
    out->n+=n;
    return 1;
}

static int
t35_unit(T35Output *out,unsigned u)
{
    char s[9];
    unsigned i=sizeof s;
    s[--i]=0;s[--i]='?';
    if(u>=32768){
        if(!t35_put(out,"\\u-"))return 0;
        u=65536-u;
    }else if(!t35_put(out,"\\u"))return 0;
    do{s[--i]='0'+u%10;u/=10;}while(u);
    return t35_put(out,s+i);
}

static int
t35_emit(T35Output *out,unsigned c)
{
    if(c==10)return t35_put(out,"\\par ");
    if(c==9)return t35_put(out,"\\tab ");
    if(c>=127){
        if(c<65536)return t35_unit(out,c);
        c-=65536;
        return t35_unit(out,0xd800+(c>>10)) && t35_unit(out,0xdc00+(c&1023));
    }
    if((c=='{' || c=='}' || c=='\\') && !t35_put(out,"\\"))return 0;
    if(out->n==B32Bytes)return 0;
    out->bytes[out->n++]=c;
    return 1;
}

static int
t35_encode(T35Output *out,T35Text *t,unsigned start,unsigned end,int rich)
{
    static const char *tags[]={"\\b","\\i","\\ul","\\strike","\\fs48"};
    unsigned i,j,c,style,prev=0,n;
    unsigned char bytes[4];
    out->n=0;
    if(rich && !t35_put(out,"{\\rtf1\\ansi\\uc1\\fs32 "))return 0;
    for(i=start;i<end;i++){
        c=t->value[i]&T35Code;
        if(!rich){
            n=u30_encode(c,bytes);
            if(n>B32Bytes-out->n)return 0;
            memmove(out->bytes+out->n,bytes,n);out->n+=n;
            continue;
        }
        style=t->value[i]>>T35Shift;
        if(style!=prev){
            if(prev && !t35_put(out,"}"))return 0;
            if(style){
                if(!t35_put(out,"{"))return 0;
                for(j=0;j<5;j++)if((style&(1U<<j)) && !t35_put(out,tags[j]))return 0;
                if(!t35_put(out," "))return 0;
            }
            prev=style;
        }
        if(!t35_emit(out,c))return 0;
    }
    if(rich && !t35_put(out,prev?"}}":"}"))return 0;
    out->bytes[out->n]=0;
    return 1;
}

/* Reject unsupported destinations instead of silently dropping content.
 * Only a literal fallback byte is consumed for each signed Unicode unit. */
static int
t35_decode(T35Text *t,const unsigned char *p,unsigned n)
{
    const unsigned char *end=p+n;
    unsigned styles[T35Depth],fallback[T35Depth],d=0,style=0,uc=1;
    unsigned i,c,bit,high=0,number,neg,digits;
    char word[20];
    if(n<8 || memcmp(p,"{\\rtf1",6) || (p[6]!='\\' && p[6]!=' '))return 0;
    t->n=0;p+=6;
    if(*p==' ')p++;
    while(p<end){
        c=*p++;
        if(c=='\r' || c=='\n')continue;
        if(high && c!='\\')return 0;
        if(c=='{'){
            if(d==T35Depth)return 0;
            styles[d]=style;fallback[d++]=uc;
            continue;
        }
        if(c=='}'){
            if(!d){
                while(p<end && (*p=='\r' || *p=='\n'))p++;
                return p==end;
            }
            style=styles[--d];uc=fallback[d];
            continue;
        }
        if(c!='\\'){
            if(c<32 || c>126 || !t35_append(t,c,style))return 0;
            continue;
        }
        if(p==end)return 0;
        if(*p=='\\' || *p=='{' || *p=='}'){
            if(high || !t35_append(t,*p++,style))return 0;
            continue;
        }
        i=0;
        while(p<end && *p>='a' && *p<='z'){
            if(i==sizeof word-1)return 0;
            word[i++]=*p++;
        }
        if(!i)return 0;
        word[i]=0;
        neg=p<end && *p=='-';
        if(neg)p++;
        number=digits=0;
        while(p<end && *p>='0' && *p<='9'){
            if(++digits>5)return 0;
            number=number*10+(*p++-'0');
        }
        if(p<end && *p==' ')p++;
        if(!strcmp(word,"u")){
            if(!digits || !number || number>(neg?32768U:32767U))return 0;
            c=neg?65536-number:number;
            if(uc){
                if(p==end || *p<32 || *p>126 || *p=='{' || *p=='}' || *p=='\\')return 0;
                p++;
            }
            if(high){
                if(c<0xdc00 || c>0xdfff)return 0;
                c=0x10000+((high-0xd800)<<10)+c-0xdc00;high=0;
            }else if(c>=0xd800 && c<=0xdbff){high=c;continue;}
            if(!t35_append(t,c,style))return 0;
            continue;
        }
        if(high || neg)return 0;
        if(!strcmp(word,"uc") && digits && number<=1){uc=number;continue;}
        if(!strcmp(word,"fs") && (number==32 || number==48)){
            style=(style&~T35Heading)|(number==48?T35Heading:0);continue;
        }
        bit=!strcmp(word,"b")?T35Bold:!strcmp(word,"i")?T35Italic:
            !strcmp(word,"ul")?T35Underline:!strcmp(word,"strike")?T35Strike:0;
        if(bit && number<=1){
            style=digits && !number?style&~bit:style|bit;
            continue;
        }
        if(digits)return 0;
        if(!strcmp(word,"plain"))style=0;
        else if(!strcmp(word,"ulnone"))style&=~T35Underline;
        else if(!strcmp(word,"par") || !strcmp(word,"line") || !strcmp(word,"tab")){
            if(!t35_append(t,word[0]=='t'?9:10,style))return 0;
        }else if(strcmp(word,"ansi") && strcmp(word,"pard"))return 0;
    }
    return 0;
}
