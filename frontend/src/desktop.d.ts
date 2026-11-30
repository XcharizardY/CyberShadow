interface Window {
  cybershadowDesktop?: {
    setChatNotificationsEnabled: (enabled: boolean) => Promise<boolean>;
    focusChatRoom: (roomKey: string) => Promise<boolean>;
  };
}
