/* SPDX-License-Identifier: GPL-3.0-only */
enum { Columns=72, Rows=20, KeyEvent=1<<24, ResizeEvent=6<<24 };
enum { DesktopUp=0xf700, DesktopDown, DesktopLeft, DesktopRight };
int pointerevent(int,int,int);
int vtinput(int (*)(void),int,int);
int desktopinput(int (*)(void),int,int);
