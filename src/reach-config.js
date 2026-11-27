'use strict';
module.exports = {
  prefix: 'zovoFiregcpview',
  triesKey: 'zovoFiregcpview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditFirebaseGcp', title: 'Audit Firebase & GCP security', command: 'zovoFiregcpview.auditFirebaseGcp' },
    { id: 'diffFirebaseGcpConfigs', title: 'Compare two Firebase/GCP configs', command: 'zovoFiregcpview.diffFirebaseGcpConfigs' },
    { id: 'exportFirebaseGcpInventory', title: 'Export Firebase/GCP inventory', command: 'zovoFiregcpview.exportFirebaseGcpInventory' },
  ],
};
