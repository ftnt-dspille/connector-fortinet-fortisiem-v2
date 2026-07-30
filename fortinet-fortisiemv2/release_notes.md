#### What's Fixed
- Added a parameter Group By in the action Run Advanced Search Query.
- Fixed the issue where widget spinner would always show the following message on the alert's detailed view when an alert was updated during re-ingestion: Please wait while Indicators are being extracted. NOTE: You need to reconfigure data ingestion for this to work.

> **Notes**
> - Only FortiSIEM versions 7.1.0 and later are supported by this connector version.
> - The FortiSIEM API no longer supports filtering incidents based on sub-categories in the List Incidents action.
> - The Time From and Time To parameters in the Get Events For Incident action are supported only in the FortiSIEM v6.7.6.
