interface Window {
  cybershadowDesktop?: {
    setChatNotificationsEnabled: (enabled: boolean) => Promise<boolean>;
    focusChatRoom: (roomKey: string) => Promise<boolean>;
    pickLocalFolder?: () => Promise<{ canceled: boolean; path?: string }>;
  };
}
